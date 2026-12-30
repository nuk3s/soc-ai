"""Tests for the ``soc-ai doctor`` dependency-surface checks.

Everything network-shaped is a test double: the gateway listing + fitness probe
are AsyncMock-patched at the doctor module's namespace (they are imported into
it), the ES/SO clients are stub classes patched over ``doctor.ElasticClient`` /
``doctor.make_auth`` — following the idiom of ``test_model_fitness.py`` (patch
where the callee looks the name up). The store checks run against a REAL
tmp-path SQLite so the migration-head derivation is exercised for real.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import time
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from elasticsearch import AuthenticationException
from pydantic import SecretStr
from soc_ai import doctor
from soc_ai.cli import _doctor
from soc_ai.config import Settings
from soc_ai.doctor import CheckResult, exit_code, run_doctor
from soc_ai.errors import SoAuthError
from soc_ai.so_client.elastic import EsSearchResult
from soc_ai.store.db import make_engine, run_migrations
from sqlalchemy import text

from tests.test_tls_status import NOW, _cert, _key, _write

# ── helpers / doubles ─────────────────────────────────────────────────────────


def _settings(tmp_path: Path, **overrides: Any) -> Settings:
    """Settings with all doctor-relevant paths pinned under tmp_path.

    Every field the doctor reads is passed explicitly so a developer's local
    ``.env`` (pydantic-settings reads it for any *unspecified* field) can't
    leak into assertions.
    """
    kwargs: dict[str, Any] = {
        "so_host": "https://so.example.com",
        "so_username": "analyst",
        "so_password": SecretStr("password123"),
        "so_verify_ssl": False,
        "es_hosts": ["https://so.example.com:9200"],
        "litellm_base_url": "http://localhost:4000",
        "api_auth_required": False,
        "soc_ai_data_dir": tmp_path / "data",
        "blocklist_data_dir": tmp_path / "blocklists",
        "blocklist_sources": ["urlhaus", "threatfox", "feodo", "tor", "internal_seed"],
        "rag_embed_model": "",
        "rag_rerank_model": "",
    }
    kwargs.update(overrides)
    return Settings(**kwargs)


def _by_name(results: list[CheckResult], name: str) -> CheckResult:
    matches = [r for r in results if r.name == name]
    assert matches, f"no result named {name!r} in {[r.name for r in results]}"
    return matches[0]


class _StubSecurity:
    """``_client.security`` double for the audit write-grant check.

    ``check_audit_write_privileges`` reaches past the ``ElasticClient``
    wrapper into the raw ``_client.security`` namespace (see its docstring in
    ``soc_ai/doctor.py`` for why), so the double needs this one extra layer.
    """

    def __init__(self, has_all_requested: bool) -> None:
        self._has_all_requested = has_all_requested

    async def has_privileges(self, **kwargs: Any) -> dict[str, Any]:
        # Derives the per-privilege breakdown from whatever was actually
        # requested, so this double doesn't hardcode (and drift from)
        # doctor.py's own privilege list.
        index_req = kwargs.get("index") or [{}]
        names = index_req[0].get("names", [])
        privileges = index_req[0].get("privileges", [])
        index_name = names[0] if names else ""
        return {
            "has_all_requested": self._has_all_requested,
            "index": {index_name: dict.fromkeys(privileges, self._has_all_requested)},
        }


class _StubElastic:
    """ElasticClient double: scripted ping/search outcomes.

    ``search`` (below) ignores the query content and always answers
    ``total``, so it doubles for both ``check_elasticsearch``'s single
    match-all search AND the index-pattern coverage check's three concurrent
    per-dataset term-searches — all get the same nonzero total, which is
    enough to keep ``test_run_doctor_all_green`` clear of the coverage
    check's WARN branches (they fire only when a dataset total is zero).
    """

    def __init__(
        self,
        *,
        ping_exc: Exception | None = None,
        search_exc: Exception | None = None,
        total: int = 42,
        has_all_requested: bool = True,
    ) -> None:
        self._ping_exc = ping_exc
        self._search_exc = search_exc
        self._total = total
        self.closed = False
        # The audit index of this month exists, so the audit writes row
        # passes with no read of the shard count.
        # The head search of the audit chain head row finds no record, and
        # the privilege read grants read.
        self._client = SimpleNamespace(
            security=_StubSecurity(has_all_requested),
            indices=SimpleNamespace(exists=AsyncMock(return_value=True)),
            search=AsyncMock(
                return_value={
                    "_shards": {"total": 1, "successful": 1, "failed": 0},
                    "hits": {"hits": []},
                }
            ),
        )

    async def ping(self) -> dict[str, Any]:
        if self._ping_exc is not None:
            raise self._ping_exc
        return {"cluster": "so-grid", "version": "8.14.3"}

    async def search(self, index: str, query: dict[str, Any], **kwargs: Any) -> EsSearchResult:
        if self._search_exc is not None:
            raise self._search_exc
        return EsSearchResult(total=self._total, took_ms=1)

    async def aclose(self) -> None:
        self.closed = True


class _StubAuth:
    """SoAuthClient double: scripted /api/info outcome."""

    def __init__(self, *, exc: Exception | None = None, status: int = 200) -> None:
        self._exc = exc
        self._status = status
        self.closed = False

    async def request(self, method: str, url: str, **kwargs: Any) -> Any:
        if self._exc is not None:
            raise self._exc
        return SimpleNamespace(status_code=self._status)

    async def aclose(self) -> None:
        self.closed = True


def _fitness(grade: str, detail: str = "graded") -> dict[str, Any]:
    return {"grade": grade, "model": "m", "legs": [], "detail": detail}


def _touch_fresh_feeds(settings: Settings) -> None:
    settings.blocklist_data_dir.mkdir(parents=True, exist_ok=True)
    for fname in ("urlhaus.csv", "threatfox.json", "feodo.csv", "tor_exits.txt"):
        (settings.blocklist_data_dir / fname).write_text("x")


async def _migrate(settings: Settings) -> None:
    engine = make_engine(settings)
    try:
        await run_migrations(engine)
    finally:
        await engine.dispose()


# ── exit-code contract ────────────────────────────────────────────────────────


def test_exit_code_fail_wins() -> None:
    ok = [CheckResult("a", "PASS", "x"), CheckResult("b", "INFO", "x")]
    warn_only = [*ok, CheckResult("c", "WARN", "x")]
    failing = [*warn_only, CheckResult("d", "FAIL", "x")]
    assert exit_code(ok) == 0
    assert exit_code(warn_only) == 0  # warnings never fail the doctor
    assert exit_code(failing) == 1


# ── check 1: config ───────────────────────────────────────────────────────────


def test_check_config_names_offending_fields(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # No .env in cwd + required env vars absent → validation error naming fields.
    monkeypatch.chdir(tmp_path)
    for var in ("SO_HOST", "SO_USERNAME", "SO_PASSWORD", "ES_HOSTS", "LITELLM_BASE_URL"):
        monkeypatch.delenv(var, raising=False)
    settings, result = doctor.check_config()
    assert settings is None
    assert result.status == "FAIL"
    assert "so_host" in result.detail
    assert ".env" in result.hint


async def test_run_doctor_config_fail_skips_dependent_checks() -> None:
    broken = (None, CheckResult("config", "FAIL", "boom", hint="fix .env"))
    with patch("soc_ai.doctor.check_config", return_value=broken):
        results = await run_doctor()
    assert [r.status for r in results] == ["FAIL", "INFO"]
    assert "skipped" in results[1].detail
    assert exit_code(results) == 1


# ── check 2: store ────────────────────────────────────────────────────────────


async def test_check_store_fresh_db_passes(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    results = await doctor.check_store(settings)
    store = _by_name(results, "store")
    assert store.status == "PASS"
    assert "fresh" in store.detail


async def test_check_store_at_head_passes(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    await _migrate(settings)
    results = await doctor.check_store(settings)
    store = _by_name(results, "store")
    assert store.status == "PASS"
    assert "migration head" in store.detail


async def test_check_store_head_mismatch_fails(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    await _migrate(settings)
    engine = make_engine(settings)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("UPDATE alembic_version SET version_num = '0001'"))
    finally:
        await engine.dispose()
    results = await doctor.check_store(settings)
    store = _by_name(results, "store")
    assert store.status == "FAIL"
    assert "0001" in store.detail
    assert "mismatch" in store.detail
    assert "serve" in store.hint  # actionable: restart migrates to head


async def test_check_store_reports_fts5(tmp_path: Path) -> None:
    # CPython's bundled SQLite ships FTS5 — the check must land INFO, not WARN.
    results = await doctor.check_store(_settings(tmp_path))
    fts = _by_name(results, "store fts5")
    assert fts.status == "INFO"
    assert "FTS5" in fts.detail


async def test_check_store_at_head_with_fts_tables_reports_fts5(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    await _migrate(settings)
    results = await doctor.check_store(settings)
    fts = _by_name(results, "store fts5")
    assert fts.status == "INFO"


async def test_check_store_warns_when_the_fts_tables_are_missing(tmp_path: Path) -> None:
    """A store migrated on a Python without FTS5 has the head but not the index.

    0017 / 0018 skip the CREATE VIRTUAL TABLE on such a SQLite and stamp the
    revision anyway, and nothing retries it later, so on this Python (which has
    FTS5) the module check alone would report BM25 retrieval as on while chat
    memory silently returns nothing. This is exactly the state the skip leaves.
    """
    settings = _settings(tmp_path)
    await _migrate(settings)
    engine = make_engine(settings)
    try:
        async with engine.begin() as conn:
            for table in ("runbook_fts", "chat_memory_fts"):
                for suffix in ("ai", "ad", "au"):
                    await conn.execute(text(f"DROP TRIGGER IF EXISTS {table}_{suffix}"))
                await conn.execute(text(f"DROP TABLE {table}"))
    finally:
        await engine.dispose()
    results = await doctor.check_store(settings)
    assert _by_name(results, "store").status == "PASS"  # the head itself is fine
    fts = _by_name(results, "store fts5")
    assert fts.status == "WARN"
    assert "runbook_fts" in fts.detail
    assert "chat_memory_fts" in fts.detail
    assert "FTS5" in fts.hint


# ── check 3: SO API + Elasticsearch ──────────────────────────────────────────


async def test_check_so_api_pass(tmp_path: Path) -> None:
    stub = _StubAuth(status=200)
    with patch("soc_ai.doctor.make_auth", return_value=stub):
        results = await doctor.check_so_api(_settings(tmp_path))
    assert _by_name(results, "security onion").status == "PASS"
    assert stub.closed


async def test_check_so_api_bad_credentials(tmp_path: Path) -> None:
    stub = _StubAuth(exc=SoAuthError("Kratos rejected credentials (HTTP 400)"))
    with patch("soc_ai.doctor.make_auth", return_value=stub):
        results = await doctor.check_so_api(_settings(tmp_path))
    so = _by_name(results, "security onion")
    assert so.status == "FAIL"
    assert "SO_USERNAME" in so.hint


async def test_check_so_api_pass_names_the_login_flow(tmp_path: Path) -> None:
    """The PASS line names the flow that carried the call.

    An SO upgrade can take one flow away. The operator has to be able to read
    which flow is carrying the writes today, without reading the log.
    """
    stub = _StubAuth(status=200)
    stub.login_flow = "browser"  # type: ignore[attr-defined]
    with patch("soc_ai.doctor.make_auth", return_value=stub):
        results = await doctor.check_so_api(_settings(tmp_path))
    so = _by_name(results, "security onion")
    assert so.status == "PASS"
    assert "(browser flow)" in so.detail

    stub = _StubAuth(status=200)
    stub.login_flow = "api"  # type: ignore[attr-defined]
    with patch("soc_ai.doctor.make_auth", return_value=stub):
        results = await doctor.check_so_api(_settings(tmp_path))
    assert "(api flow)" in _by_name(results, "security onion").detail


async def test_check_so_api_401_names_the_session_refusal(tmp_path: Path) -> None:
    """A 401 after a successful login is an auth-mechanism mismatch.

    The old hint sent the operator to the SO user's role grants. On the SO 3.3
    outage those grants were correct (analyst and superuser); SOC had stopped
    accepting the session soc-ai presented.
    """
    stub = _StubAuth(status=401)
    with patch("soc_ai.doctor.make_auth", return_value=stub):
        results = await doctor.check_so_api(_settings(tmp_path))
    so = _by_name(results, "security onion")
    assert so.status == "FAIL"
    assert "401" in so.detail
    assert "SOC refused the session" in so.hint
    assert "Check the SO version and the login flow" in so.hint
    assert "role grants" not in so.hint


async def test_check_so_api_throttled_login(tmp_path: Path) -> None:
    stub = _StubAuth(
        exc=SoAuthError(
            "SO throttled the login. The login endpoint answered HTTP 302 and sent no login flow."
        )
    )
    with patch("soc_ai.doctor.make_auth", return_value=stub):
        results = await doctor.check_so_api(_settings(tmp_path))
    so = _by_name(results, "security onion")
    assert so.status == "FAIL"
    assert "throttled the login" in so.detail
    assert "repeated logins" in so.hint
    assert "unreachable" not in so.detail


async def test_check_so_api_held_login_names_the_refusal(tmp_path: Path) -> None:
    """The backoff error must not read as an unreachable grid."""
    stub = _StubAuth(
        exc=SoAuthError(
            "SOC refused the last session. soc-ai holds the login for 30 more "
            "seconds. Check the SO version and the login flow."
        )
    )
    with patch("soc_ai.doctor.make_auth", return_value=stub):
        results = await doctor.check_so_api(_settings(tmp_path))
    so = _by_name(results, "security onion")
    assert so.status == "FAIL"
    assert "SOC refused the session" in so.hint
    assert "unreachable" not in so.detail


async def test_check_so_api_unreachable(tmp_path: Path) -> None:
    stub = _StubAuth(exc=SoAuthError("Kratos login flow init failed: connect timeout"))
    with patch("soc_ai.doctor.make_auth", return_value=stub):
        results = await doctor.check_so_api(_settings(tmp_path))
    so = _by_name(results, "security onion")
    assert so.status == "FAIL"
    assert "unreachable" in so.detail
    assert "SO_HOST" in so.hint


async def test_check_elasticsearch_pass(tmp_path: Path) -> None:
    stub = _StubElastic(total=42)
    with patch("soc_ai.doctor.ElasticClient", return_value=stub):
        results = await doctor.check_elasticsearch(_settings(tmp_path))
    es = _by_name(results, "elasticsearch")
    assert es.status == "PASS"
    assert "so-grid" in es.detail
    assert stub.closed


async def test_check_elasticsearch_auth_fail(tmp_path: Path) -> None:
    exc = AuthenticationException("security_exception: unable to authenticate", None, None)
    stub = _StubElastic(ping_exc=exc)
    with patch("soc_ai.doctor.ElasticClient", return_value=stub):
        results = await doctor.check_elasticsearch(_settings(tmp_path))
    es = _by_name(results, "elasticsearch")
    assert es.status == "FAIL"
    assert "authentication failed" in es.detail
    assert "ES_USERNAME" in es.hint


async def test_check_elasticsearch_unreachable(tmp_path: Path) -> None:
    stub = _StubElastic(ping_exc=ConnectionError("connection refused"))
    with patch("soc_ai.doctor.ElasticClient", return_value=stub):
        results = await doctor.check_elasticsearch(_settings(tmp_path))
    es = _by_name(results, "elasticsearch")
    assert es.status == "FAIL"
    assert "unreachable" in es.detail
    assert "ES_HOSTS" in es.hint


async def test_check_elasticsearch_zero_match_pattern_warns(tmp_path: Path) -> None:
    stub = _StubElastic(total=0)
    with patch("soc_ai.doctor.ElasticClient", return_value=stub):
        results = await doctor.check_elasticsearch(_settings(tmp_path))
    es = _by_name(results, "elasticsearch")
    assert es.status == "WARN"  # a WARN, not a FAIL — auth worked, pattern is off
    assert "matched no documents" in es.detail
    assert "EVENTS_INDEX_PATTERN" in es.hint


# The partial-read opt-out must not reach the doctor either
#
# `es_fail_on_partial_results=False` is an operator's answer for their QUERIES.
# It reached both of these checks through the shared ElasticClient, so setting
# it turned a half-read grid into a config diagnosis: "the events pattern
# matched no documents", "wrong pattern or an idle grid". Both send the admin
# to edit EVENTS_INDEX_PATTERN while a shard is down. The coverage check even
# documented the guarantee and kept a GridPartialResultsError arm that the
# opt-out had made unreachable.
#
# These ride a REAL ElasticClient over a stubbed transport, because the thing
# under test is the interaction with `_check_complete`, which a hand-rolled
# double would define away.


def _half_read_grid(settings: Settings) -> Any:
    """A real client whose every search reads 2 of 4 shards."""
    from unittest.mock import AsyncMock as _AsyncMock

    from soc_ai.so_client.elastic import ElasticClient as _RealElasticClient

    raw = _AsyncMock()
    raw.info.return_value = {"cluster_name": "so-grid", "version": {"number": "8.14.3"}}
    raw.search.return_value = {
        "took": 5,
        "timed_out": False,
        "_shards": {"total": 4, "successful": 2, "failed": 2},
        "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
    }
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=raw):
        return _RealElasticClient(settings)


async def test_check_elasticsearch_does_not_call_a_half_read_grid_a_wrong_pattern(
    tmp_path: Path,
) -> None:
    """Opt-out on, 2 of 4 shards down: the pattern is not the finding."""
    settings = _settings(tmp_path, es_fail_on_partial_results=False)
    with patch("soc_ai.doctor.ElasticClient", return_value=_half_read_grid(settings)):
        results = await doctor.check_elasticsearch(settings)
    es = _by_name(results, "elasticsearch")
    assert es.status == "FAIL"
    assert "matched no documents" not in es.detail
    assert "EVENTS_INDEX_PATTERN" not in es.hint
    assert "shard" in es.detail


async def test_check_elasticsearch_says_answered_rather_than_unreachable(
    tmp_path: Path,
) -> None:
    """A grid that replied in 5ms off half its shards is not unreachable, and
    the connectivity remedy would send the admin to the wrong system."""
    settings = _settings(tmp_path)
    with patch("soc_ai.doctor.ElasticClient", return_value=_half_read_grid(settings)):
        results = await doctor.check_elasticsearch(settings)
    es = _by_name(results, "elasticsearch")
    assert "unreachable" not in es.detail
    assert "firewall" not in es.hint


def _slow_grid(settings: Settings) -> Any:
    """A real client whose every search times out at the probe budget."""
    from unittest.mock import AsyncMock as _AsyncMock

    from elastic_transport import ConnectionTimeout as _ConnectionTimeout
    from soc_ai.so_client.elastic import ElasticClient as _RealElasticClient

    raw = _AsyncMock()
    raw.info.return_value = {"cluster_name": "so-grid", "version": {"number": "8.14.3"}}
    raw.search.side_effect = _ConnectionTimeout("Connection timed out")
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=raw):
        return _RealElasticClient(settings)


async def test_coverage_check_states_only_what_a_slow_count_measured(
    tmp_path: Path,
) -> None:
    """Two counts that pass the probe budget give a warning with measured facts.

    Production read this row as "Fix Elasticsearch connectivity first" on
    2026-10-05 while the reachability rows of the same run passed. The text
    of that fix then said "The grid answered the reachability rows of this
    run. This is grid latency. The connection to the grid works." This check
    runs beside those rows and reads none of them, so it knew neither fact
    (2026-11-19). The control: a refused connection keeps the connectivity
    hint.
    """
    settings = _settings(tmp_path)
    grid = _slow_grid(settings)
    with patch("soc_ai.doctor.ElasticClient", return_value=grid):
        result = await doctor.check_index_pattern_coverage(settings)
    assert result.status == "WARN"
    assert "did not end in 5 s, in two attempts" in result.detail
    assert "The coverage of the pattern is unknown." in result.detail
    # No fact that this check did not measure, and no label for a diagnosis.
    for claim in ("latency", "connection to the grid works", "reachability rows", "answered"):
        assert claim not in result.detail
    # The hint names the row that holds the fact, for both outcomes of it.
    assert result.hint is not None
    assert 'the row "elasticsearch" of this doctor run' in result.hint
    assert "If that row passes" in result.hint and "node load" in result.hint
    assert "If that row fails, correct that row first." in result.hint
    assert "Fix the grid connection" not in result.hint
    # Two attempts of three counts each.
    assert grid._client.search.await_count == 6

    from unittest.mock import AsyncMock as _AsyncMock

    from elastic_transport import ConnectionError as _ConnectionError
    from soc_ai.so_client.elastic import ElasticClient as _RealElasticClient

    raw = _AsyncMock()
    raw.search.side_effect = _ConnectionError("Connection refused")
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=raw):
        refused = _RealElasticClient(settings)
    with patch("soc_ai.doctor.ElasticClient", return_value=refused):
        result = await doctor.check_index_pattern_coverage(settings)
    assert result.status == "WARN"
    assert "two attempts" not in result.detail
    assert result.hint is not None and "grid connection" in result.hint.lower()
    # A refused connection gets one attempt: a second one answers nothing new.
    assert raw.search.await_count == 3


async def test_coverage_check_takes_the_answer_of_a_second_attempt(tmp_path: Path) -> None:
    """A first count that passes the probe budget is no warning when the second answers.

    On production the first count of a dataset took 7.3 s against a budget of
    5 s, and the same count then took 0.03 s (2026-11-19). The row warned on
    a grid that answers. The control above: two slow attempts still warn.
    """
    from unittest.mock import AsyncMock as _AsyncMock

    from elastic_transport import ConnectionTimeout as _ConnectionTimeout
    from soc_ai.so_client.elastic import ElasticClient as _RealElasticClient

    settings = _settings(tmp_path)
    answer = {
        "took": 3,
        "timed_out": False,
        "_shards": {"total": 3, "successful": 3, "skipped": 0, "failed": 0},
        "hits": {"total": {"value": 42, "relation": "eq"}, "hits": []},
    }
    raw = _AsyncMock()
    # The first attempt: one of the three counts passes the budget.
    raw.search.side_effect = [_ConnectionTimeout("Connection timed out"), answer, answer] + [
        answer
    ] * 3
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=raw):
        grid = _RealElasticClient(settings)
    with patch("soc_ai.doctor.ElasticClient", return_value=grid):
        result = await doctor.check_index_pattern_coverage(settings)
    assert result.status == "PASS", result.detail
    assert "suricata.alert=42" in result.detail
    assert "two attempts" not in result.detail
    assert raw.search.await_count == 6


async def test_coverage_check_reaches_its_partial_arm_under_the_opt_out(
    tmp_path: Path,
) -> None:
    """The arm was written for this and the opt-out made it dead code."""
    settings = _settings(tmp_path, es_fail_on_partial_results=False)
    with patch("soc_ai.doctor.ElasticClient", return_value=_half_read_grid(settings)):
        result = await doctor.check_index_pattern_coverage(settings)
    assert result.status == "WARN"
    assert "partial results" in result.detail
    assert "no suricata/auth/syslog events" not in result.detail


async def test_the_doctor_checks_are_unchanged_on_a_whole_read_grid(tmp_path: Path) -> None:
    """The over-correction control: with every shard answering, both checks
    read exactly as they did, at either setting."""
    for opt_out in (True, False):
        settings = _settings(tmp_path, es_fail_on_partial_results=not opt_out)
        with patch("soc_ai.doctor.ElasticClient", return_value=_StubElastic(total=42)):
            es = _by_name(await doctor.check_elasticsearch(settings), "elasticsearch")
            coverage = await doctor.check_index_pattern_coverage(settings)
        assert es.status == "PASS", opt_out
        assert "so-grid" in es.detail
        assert coverage.status == "PASS", opt_out


# ── check 4: gateway ─────────────────────────────────────────────────────────


async def test_check_gateway_down_fails(tmp_path: Path) -> None:
    listing = AsyncMock(return_value=([], "ConnectError: All connection attempts failed"))
    with patch("soc_ai.doctor.list_gateway_models", listing):
        results = await doctor.check_gateway(_settings(tmp_path))
    gw = _by_name(results, "gateway")
    assert gw.status == "FAIL"
    assert "LITELLM_BASE_URL" in gw.hint


async def test_check_gateway_row_holds_no_user_and_no_password(tmp_path: Path) -> None:
    """setup.sh prints the doctor, so the row can go to a pasted report."""
    base = "http://svc:changeme@gw.example.com:4000/tenant"
    settings = _settings(tmp_path, litellm_base_url=base)
    listing = AsyncMock(return_value=(["m"], None))
    with patch("soc_ai.doctor.list_gateway_models", listing):
        results = await doctor.check_gateway(settings)
    row = _by_name(results, "gateway")
    assert row.status == "PASS"
    assert row.detail == "http://gw.example.com:4000/tenant serves 1 models"
    assert not [r for r in results if "changeme" in f"{r.detail} {r.hint}"]
    # The calls keep the user and the password.
    assert "svc:changeme@" in str(settings.litellm_base_url)


async def test_check_gateway_analyst_model_missing_warns(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    listing = AsyncMock(return_value=(["some-other-model"], None))
    with patch("soc_ai.doctor.list_gateway_models", listing):
        results = await doctor.check_gateway(settings)
    assert _by_name(results, "gateway").status == "PASS"
    analyst = _by_name(results, "analyst model")
    assert analyst.status == "WARN"  # may still resolve via a gateway alias
    assert "alias" in analyst.hint


async def test_check_gateway_rag_models(tmp_path: Path) -> None:
    settings = _settings(tmp_path, rag_embed_model="embed-x", rag_rerank_model="rerank-y")
    listing = AsyncMock(return_value=([settings.analyst_model, "embed-x"], None))
    with patch("soc_ai.doctor.list_gateway_models", listing):
        results = await doctor.check_gateway(settings)
    assert _by_name(results, "rag embed model").status == "PASS"
    rerank = _by_name(results, "rag rerank model")
    assert rerank.status == "WARN"
    assert "fail-soft" in rerank.hint


async def test_check_gateway_unset_rag_models_skipped(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    listing = AsyncMock(return_value=([settings.analyst_model], None))
    with patch("soc_ai.doctor.list_gateway_models", listing):
        results = await doctor.check_gateway(settings)
    names = [r.name for r in results]
    assert "rag embed model" not in names
    assert "rag rerank model" not in names


async def test_check_gateway_oracle_model_missing_warns(tmp_path: Path) -> None:
    """The grader gets a row, because its failure is attributed to the analyst.

    The Oracle grades every nightly batch and the quality alarm is computed from
    its verdicts. An Oracle that stopped resolving would surface as the analyst
    model's agreement collapsing, on a doctor printing all-PASS — so the hint
    names that misattribution rather than just the missing id.
    """
    settings = _settings(tmp_path, oracle_enabled=True, oracle_model="grader-z")
    listing = AsyncMock(return_value=([settings.analyst_model], None))
    with patch("soc_ai.doctor.list_gateway_models", listing):
        results = await doctor.check_gateway(settings)
    row = _by_name(results, "oracle model")
    assert row.status == "WARN"
    assert "grades the nightly quality batch" in row.detail
    assert "analyst regression" in row.hint


async def test_check_gateway_oracle_model_served_passes(tmp_path: Path) -> None:
    settings = _settings(tmp_path, oracle_enabled=True, oracle_model="grader-z")
    listing = AsyncMock(return_value=([settings.analyst_model, "grader-z"], None))
    with patch("soc_ai.doctor.list_gateway_models", listing):
        results = await doctor.check_gateway(settings)
    assert _by_name(results, "oracle model").status == "PASS"


async def test_check_gateway_oracle_row_absent_when_oracle_is_off(tmp_path: Path) -> None:
    """No egress, no grader, no row. A WARN about a model nobody calls is noise
    of exactly the kind that teaches operators to skip the doctor."""
    settings = _settings(tmp_path, oracle_enabled=False, oracle_model="grader-z")
    listing = AsyncMock(return_value=([settings.analyst_model], None))
    with patch("soc_ai.doctor.list_gateway_models", listing):
        results = await doctor.check_gateway(settings)
    assert "oracle model" not in [r.name for r in results]


# ── check 5: model fitness ───────────────────────────────────────────────────


def test_doctor_fitness_bound_sits_above_the_probes_own_budget() -> None:
    """The wrapper must outlast the probe it wraps.

    These constants live in different modules and have drifted twice: doctor's
    40s wrapper sat under a probe budget that had grown to 100s and then 130s,
    so doctor cancelled healthy probes mid-leg and reported its own impatience
    as a model failure. Pinning the relation, not the numbers, lets the probe
    budget move without re-breaking doctor."""
    from soc_ai.webui import probes

    assert doctor._FITNESS_TIMEOUT_S > probes._FITNESS_TOTAL_TIMEOUT_S


async def test_check_model_fitness_unfit_is_fail(tmp_path: Path) -> None:
    probe = AsyncMock(return_value=_fitness("fail", "m: structured_output=fail"))
    with patch("soc_ai.doctor.probe_model_fitness", probe):
        results = await doctor.check_model_fitness(_settings(tmp_path))
    fit = _by_name(results, "model fitness")
    assert fit.status == "FAIL"  # the silent all-fallback-verdicts trap
    assert "only fallback" in fit.hint


async def test_check_model_fitness_degraded_is_warn(tmp_path: Path) -> None:
    probe = AsyncMock(return_value=_fitness("degraded", "m: reasoning_budget=degraded"))
    with patch("soc_ai.doctor.probe_model_fitness", probe):
        results = await doctor.check_model_fitness(_settings(tmp_path))
    assert _by_name(results, "model fitness").status == "WARN"


def _leg(name: str, grade: str, detail: str, cause: str | None = None) -> dict[str, Any]:
    return {"name": name, "ok": grade == "pass", "grade": grade, "detail": detail, "cause": cause}


@pytest.mark.parametrize("cause", ["timeout", "transport"])
async def test_check_model_fitness_unmeasured_leg_is_warn_could_not_measure(
    tmp_path: Path, cause: str
) -> None:
    """A leg cut off by the gateway measured nothing. It must not read as an unfit model."""
    cut = (
        "structured_output cut off after 30.0 s (budget 30 s). "
        "It is not a model capability failure."
    )
    result = {
        "grade": "fail",
        "model": "m",
        "detail": "m: structured_output=fail, reasoning_budget=degraded",
        "legs": [
            _leg("structured_output", "fail", cut, cause),
            _leg("tool_loop", "pass", "tool invoked + final answer"),
            _leg("reasoning_budget", "degraded", "timed out", "timeout"),
        ],
    }
    with patch("soc_ai.doctor.probe_model_fitness", AsyncMock(return_value=result)):
        [row] = await doctor.check_model_fitness(_settings(tmp_path))
    assert row.status == "WARN"
    assert row.detail.startswith("could not measure m.")
    assert cut in row.detail
    assert "ANALYST_MODEL" not in row.hint and "Point" not in row.hint
    assert "\u2014" not in row.detail + row.hint and "\u2013" not in row.detail + row.hint


async def test_check_model_fitness_capability_failure_beside_a_timeout_is_still_fail(
    tmp_path: Path,
) -> None:
    """Negative control: one leg that measured a failure outranks a leg that could not measure."""
    result = {
        "grade": "fail",
        "model": "m",
        "detail": "m: structured_output=fail, tool_loop=fail",
        "legs": [
            _leg("structured_output", "fail", "cut off", "timeout"),
            _leg("tool_loop", "fail", "no final answer"),
        ],
    }
    with patch("soc_ai.doctor.probe_model_fitness", AsyncMock(return_value=result)):
        [row] = await doctor.check_model_fitness(_settings(tmp_path))
    assert row.status == "FAIL"
    assert "ANALYST_MODEL" in row.hint


# ── check 6: egress posture (INFO only, never pass/fail) ─────────────────────


def test_check_egress_posture_is_info_only(tmp_path: Path) -> None:
    settings = _settings(
        tmp_path,
        oracle_enabled=True,  # even an enabled egress is INFO, never WARN/FAIL
        notify_enabled=False,
        analyst_cloud_redaction=False,
    )
    results = doctor.check_egress_posture(settings)
    assert results, "expected egress posture lines"
    assert all(r.status == "INFO" for r in results)
    names = {r.name for r in results}
    assert {"egress", "egress: oracle", "egress: analyst_cloud"} <= names
    # The doctor and the Egress policy page name the same destinations.
    assert {"egress: misp", "egress: update_check"} <= names
    oracle = _by_name(results, "egress: oracle")
    assert oracle.detail.startswith("ON")


def test_doctor_egress_lists_every_row_the_egress_policy_page_lists(tmp_path: Path) -> None:
    """Same rows, same source: web search, page fetch and online enrichment too.

    The doctor listed six of the nine rows, and the three it left out were the
    ones switched on. Every row line also ends in one period, never two.
    """
    from soc_ai.api.webui.routes_config import _egress_destinations

    settings = _settings(tmp_path)
    page_ids = {row["id"] for row in _egress_destinations(settings)}
    assert {"web_search", "crawl", "online_enrichment"} <= page_ids
    results = doctor.check_egress_posture(settings)
    doctor_ids = {r.name.removeprefix("egress: ") for r in results if r.name != "egress"}
    assert doctor_ids == page_ids
    assert not any(".." in r.detail for r in results)


# ── check 6b: a gateway outside the network with the redaction off ───────────


def _gateway_row(tmp_path: Path, url: str, *, redaction: bool = False, **over: Any) -> CheckResult:
    """The row, with each name lookup and each connection made an error."""
    settings = _settings(tmp_path, litellm_base_url=url, analyst_cloud_redaction=redaction, **over)
    refuse = AssertionError("the row must not touch the network")
    with (
        patch("socket.getaddrinfo", side_effect=refuse) as lookup,
        patch("socket.create_connection", side_effect=refuse) as connect,
    ):
        [row] = doctor.check_gateway_redaction(settings)
    lookup.assert_not_called()
    connect.assert_not_called()
    assert row.name == "gateway redaction"
    return row


_INTERNAL_GATEWAYS = [
    "http://10.1.2.3:4000",
    "http://172.20.0.5:4000",
    "http://192.168.1.9:4000",
    "http://100.64.0.9:4000",
    "http://169.254.1.1:4000",
    "http://[fd00::1]:4000",
    "http://[fe80::1]:4000",
    "http://127.0.0.1:4000",
    "http://localhost:4000",
    "http://gw.localhost:4000",
    "http://[::1]:4000",
    "http://litellm:4000",
    "https://litellm.test.lan",
    "https://litellm.local",
    "https://litellm.internal",
    "https://litellm.home.arpa",
    "http://llm.lan.:4000",
]
_OUTSIDE_GATEWAYS = [
    "https://api.example.com",
    "https://api.example.com/v1",
    "http://203.0.113.7:4000",
    "http://198.51.100.7:4000",
    "http://172.32.0.1:4000",
    "http://100.128.0.1:4000",
    "http://[2001:db8::1]:4000",
    "https://lan.example.com",
    "https://litellm.notlan",
    "http://10.example.com:4000",
    # A number is an IPv4 address in another form, not a single-label name.
    "http://3405803783:4000",
    "http://0xcb00710b:4000",
]


@pytest.mark.parametrize("url", _INTERNAL_GATEWAYS)
def test_gateway_redaction_passes_on_an_internal_gateway(tmp_path: Path, url: str) -> None:
    row = _gateway_row(tmp_path, url)
    assert row.status == "PASS", row.detail
    assert "is internal" in row.detail
    assert "only if that gateway routes to a cloud provider" in row.detail


@pytest.mark.parametrize("url", _OUTSIDE_GATEWAYS)
def test_gateway_redaction_warns_on_an_outside_gateway_in_clear(tmp_path: Path, url: str) -> None:
    row = _gateway_row(tmp_path, url)
    assert row.status == "WARN", row.detail
    assert "ANALYST_CLOUD_REDACTION is off" in row.detail
    assert "leave the network with no redaction" in row.detail
    assert "set ANALYST_CLOUD_REDACTION=true in .env" in row.hint
    # A warning, not a failure.
    assert exit_code([row]) == 0


@pytest.mark.parametrize("url", _OUTSIDE_GATEWAYS)
def test_gateway_redaction_passes_with_the_redaction_on(tmp_path: Path, url: str) -> None:
    row = _gateway_row(tmp_path, url, redaction=True)
    assert row.status == "PASS", row.detail
    assert "outside the network" in row.detail
    assert "Some data still leaves in clear" in row.detail


def test_gateway_redaction_reads_the_internal_settings_of_the_operator(tmp_path: Path) -> None:
    """A split-horizon name and a public range that the operator owns are internal."""
    name, address = "https://llm.example.com", "http://203.0.113.7:4000"
    assert _gateway_row(tmp_path, name).status == "WARN"
    warning = _gateway_row(tmp_path, address)
    assert warning.status == "WARN"
    assert "If the name is internal, add its suffix to ORACLE_INTERNAL_SUFFIXES." in warning.hint
    assert "If the address is internal, add its range to INTERNAL_CIDRS." in warning.hint
    suffixes = {"oracle_internal_suffixes": ".example.com"}
    assert _gateway_row(tmp_path, name, **suffixes).status == "PASS"
    assert _gateway_row(tmp_path, address, internal_cidrs="203.0.113.0/24").status == "PASS"
    # A custom suffix list does not turn a .lan gateway into an outside one.
    assert _gateway_row(tmp_path, "https://litellm.test.lan", **suffixes).status == "PASS"


async def test_gateway_redaction_names_the_console_when_a_saved_value_wins(tmp_path: Path) -> None:
    """.env holds true and the console holds false: the hint names the console."""
    from soc_ai.store.config_overrides import WHITELIST_BY_KEY, set_override
    from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations

    settings = _settings(
        tmp_path, litellm_base_url="https://api.example.com", analyst_cloud_redaction=True
    )
    assert doctor.check_gateway_redaction(settings)[0].status == "PASS"
    engine = make_engine(settings)
    await run_migrations(engine)
    async with make_sessionmaker(engine)() as db:
        await set_override(db, "analyst_cloud_redaction", False, updated_by=None)
    await engine.dispose()

    assert await doctor.apply_persisted_overrides(settings) == ["analyst_cloud_redaction"]
    [row] = doctor.check_gateway_redaction(settings)
    assert row.status == "WARN"
    spec = WHITELIST_BY_KEY["analyst_cloud_redaction"]
    assert f'"{spec.label}" in Settings > {spec.section} of the config console' in row.hint
    assert "A value saved in the console overrides .env." in row.hint


def test_gateway_redaction_never_prints_the_credentials_of_the_url(tmp_path: Path) -> None:
    row = _gateway_row(tmp_path, "https://someone:changeme@api.example.com")
    assert row.status == "WARN"
    assert "changeme" not in row.detail + row.hint


def test_gateway_redaction_states_an_unset_gateway(tmp_path: Path) -> None:
    settings = _settings(tmp_path).model_copy(update={"litellm_base_url": ""})
    [row] = doctor.check_gateway_redaction(settings)
    assert row.status == "INFO"
    assert "no model gateway is set" in row.detail


def test_setup_sh_and_the_doctor_use_one_rule_for_an_internal_gateway(tmp_path: Path) -> None:
    """The functions of setup.sh give each address the answer of the doctor."""
    script = (Path(__file__).resolve().parents[1] / "setup.sh").read_text(encoding="utf-8")
    parts = []
    for func in ("gateway_host", "ipv4_host", "loopback_host", "internal_host"):
        match = re.search(rf"(?ms)^{func}\(\)\{{\n.*?^\}}$", script)
        assert match, f"setup.sh has no function {func}"
        parts.append(match.group(0))
    parts.append(
        'for u in "$@"; do internal_host "$(gateway_host "$u")" && echo in || echo out; done'
    )
    urls = _INTERNAL_GATEWAYS + _OUTSIDE_GATEWAYS
    proc = subprocess.run(
        ["bash", "-c", "\n".join(parts), "bash", *urls],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    shell = dict(zip(urls, proc.stdout.split(), strict=True))
    row = {u: "in" if _gateway_row(tmp_path, u).status == "PASS" else "out" for u in urls}
    assert shell == row


# ── check 5c: audit chain (last 24 h) ────────────────────────────────────────


def _chain_result(**overrides: Any) -> Any:
    from soc_ai.audit.verify import ChainVerifyResult

    base: dict[str, Any] = {
        "ok": True,
        "records_verified": 21000,
        "first_broken_seq": None,
        "first_seq": 762325,
        "last_seq": 783324,
        "capped": False,
        "epochs": 1,
        "first_broken_epoch_start": None,
        "epochs_broken": 0,
        "newest_broken_epoch_start": None,
        "latest_epoch_broken": False,
    }
    base.update(overrides)
    return ChainVerifyResult(**base)


_BROKEN = {
    "ok": False,
    "first_broken_seq": 770001,
    "first_broken_epoch_start": "2026-09-30T00:00:00+00:00",
    "epochs_broken": 1,
    "newest_broken_epoch_start": "2026-09-30T00:00:00+00:00",
    "latest_epoch_broken": True,
}


async def test_audit_chain_row_passes_on_an_intact_day(tmp_path: Path) -> None:
    verify = AsyncMock(return_value=_chain_result())
    with patch("soc_ai.audit.verify.verify_audit_chain", verify):
        row = await doctor.check_audit_chain(_settings(tmp_path))
    assert row.name == "audit chain"
    assert row.status == "PASS"
    assert "762325..783324" in row.detail
    assert verify.call_args.kwargs["days"] == 1
    assert verify.call_args.kwargs["max_records"] is not None  # a bounded read


async def test_audit_chain_row_warns_on_duplicates_and_fails_on_an_edit(tmp_path: Path) -> None:
    """Duplicates only is a WARN that says nothing was altered; an edit is a FAIL."""
    dup = _chain_result(
        **_BROKEN,
        duplicate_seqs=6,
        extra_records=6,
        max_claimants=2,
        break_kinds=("duplicate_seq",),
        newest_break_kind="duplicate_seq",
    )
    with patch("soc_ai.audit.verify.verify_audit_chain", AsyncMock(return_value=dup)):
        row = await doctor.check_audit_chain(_settings(tmp_path))
    assert row.status == "WARN"
    assert "duplicate sequence numbers" in row.detail
    assert "No record was altered" in row.detail

    edit = _chain_result(
        **_BROKEN,
        altered_records=1,
        break_kinds=("content_altered",),
        newest_break_kind="content_altered",
    )
    with patch("soc_ai.audit.verify.verify_audit_chain", AsyncMock(return_value=edit)):
        row = await doctor.check_audit_chain(_settings(tmp_path))
    assert row.status == "FAIL"
    assert "a record was altered" in row.detail
    assert "No record was altered" not in row.detail


async def test_audit_chain_row_over_zero_records_is_info(tmp_path: Path) -> None:
    """A PASS over zero records verified nothing (dogfood 2026-10-19, R5-D27)."""
    verify = AsyncMock(return_value=_chain_result(records_verified=0))
    with patch("soc_ai.audit.verify.verify_audit_chain", verify):
        row = await doctor.check_audit_chain(_settings(tmp_path))
    assert row.status == "INFO"
    assert "no audit record" in row.detail
    assert "Nothing to verify" in row.detail


async def test_audit_chain_row_is_not_checked_when_the_grid_is_slow(tmp_path: Path) -> None:
    """A slow grid is INFO "not checked", never PASS and never a chain FAIL."""

    async def _slow(*_a: Any, **_k: Any) -> Any:
        await asyncio.sleep(5)
        return _chain_result()

    with patch("soc_ai.audit.verify.verify_audit_chain", _slow):
        row = await doctor.check_audit_chain(_settings(tmp_path), timeout_s=0.05)
    assert row.status == "INFO"
    assert row.detail.startswith("not checked: the grid did not answer in")


# ── check 7: blocklist freshness ─────────────────────────────────────────────


def test_check_blocklists_fresh_passes(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _touch_fresh_feeds(settings)
    results = doctor.check_blocklists(settings)
    assert _by_name(results, "blocklists").status == "PASS"


def test_check_blocklists_missing_and_stale_warn(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    settings.blocklist_data_dir.mkdir(parents=True, exist_ok=True)
    stale = settings.blocklist_data_dir / "urlhaus.csv"
    stale.write_text("x")
    thirty_days_ago = time.time() - 30 * 86400
    os.utime(stale, (thirty_days_ago, thirty_days_ago))
    results = doctor.check_blocklists(settings)
    bl = _by_name(results, "blocklists")
    assert bl.status == "WARN"  # never FAIL — triage is fail-open on stale feeds
    assert "stale" in bl.detail
    assert "urlhaus" in bl.detail
    assert "never refreshed" in bl.detail  # the other feeds have no file at all
    # No Auth-Key here, so the hint must not send the operator at a command that
    # skips these three feeds by design — see the pair of tests below.
    assert "ABUSE_CH_AUTH_KEY is not set" in bl.hint


def test_blocklist_hint_names_what_would_actually_clear_it(tmp_path: Path) -> None:
    """The recurring, unclearable prod warning.

    Three abuse.ch feeds were missing and the hint said "run `soc-ai blocklists
    refresh`". Without an Auth-Key that command skips exactly those three, so the
    warning came back every day with advice that could not work, and neither of
    the two things that WOULD clear it was mentioned. A warning nobody can act on
    teaches its reader to stop reading the doctor.
    """
    settings = _settings(tmp_path)
    assert settings.abuse_ch_auth_key is None
    settings.blocklist_data_dir.mkdir(parents=True, exist_ok=True)
    hint = _by_name(doctor.check_blocklists(settings), "blocklists").hint

    assert "ABUSE_CH_AUTH_KEY is not set" in hint
    # Both real options, not just the one that needs a third party.
    assert "register at https://auth.abuse.ch/" in hint
    assert "from `blocklist_sources`" in hint
    # And it must not offer the refresh as the fix for the three it skips.
    refresh = next((x for x in hint.split(". ") if x.startswith("Run `soc-ai blocklists")), "")
    assert "URLhaus" not in refresh
    assert "Feodo" not in refresh and "ThreatFox" not in refresh


def test_blocklist_hint_gives_the_step_for_tor_beside_the_key_step(tmp_path: Path) -> None:
    """Tor needs no key, and a refresh fetches it.

    The range doctor said "never refreshed: urlhaus, threatfox, feodo, tor".
    The hint named the abuse.ch key and gave no step for tor (dogfood
    2026-10-19, R1-D21).
    """
    settings = _settings(tmp_path)
    settings.blocklist_sources = ["urlhaus", "threatfox", "feodo", "tor"]
    settings.blocklist_data_dir.mkdir(parents=True, exist_ok=True)
    hint = _by_name(doctor.check_blocklists(settings), "blocklists").hint

    # Round 2 (V2-3): the hint read "to fetch tor. feodo, threatfox, urlhaus
    # need ...": a sentence that starts lowercase, with the config ids as names.
    assert "Run `soc-ai blocklists refresh` to fetch the Tor feed." in hint
    assert "The Feodo, ThreatFox and URLhaus feeds need an abuse.ch Auth-Key." in hint
    assert "Or remove `feodo`, `threatfox` and `urlhaus` from `blocklist_sources`." in hint
    assert "\u2014" not in hint and "\u2013" not in hint
    # Every sentence starts with a capital or a code span.
    for sentence in hint.split(". "):
        assert sentence[:1].isupper() or sentence.startswith("`"), sentence


def test_blocklist_hint_is_the_ordinary_one_when_the_key_is_set(tmp_path: Path) -> None:
    """With a key, refreshing IS the fix, so the hint says so. The special case
    is the missing key, not the abuse.ch feeds."""
    settings = _settings(tmp_path)
    settings.abuse_ch_auth_key = SecretStr("not-a-real-key")
    settings.blocklist_data_dir.mkdir(parents=True, exist_ok=True)
    hint = _by_name(doctor.check_blocklists(settings), "blocklists").hint

    assert "Run `soc-ai blocklists refresh` to fetch" in hint
    assert "ABUSE_CH_AUTH_KEY is not set" not in hint


def test_blocklist_hint_ignores_a_missing_feed_that_needs_no_key(tmp_path: Path) -> None:
    """Tor needs no key. If it is the only thing missing, refreshing fixes it and
    the hint must not blame a key that is irrelevant to it."""
    settings = _settings(tmp_path)
    settings.blocklist_sources = ["tor"]
    settings.blocklist_data_dir.mkdir(parents=True, exist_ok=True)
    hint = _by_name(doctor.check_blocklists(settings), "blocklists").hint

    assert "Run `soc-ai blocklists refresh` to fetch the Tor feed." in hint
    assert "ABUSE_CH_AUTH_KEY is not set" not in hint


@pytest.mark.parametrize("sources", [["tor"], ["urlhaus", "tor"], ["internal_seed", "tor"]])
def test_blocklist_hint_gives_a_step_for_a_host_with_no_internet(
    tmp_path: Path, sources: list[str]
) -> None:
    """Each step of the hint needed the internet (panel 1.6.2, Medium 8)."""
    settings = _settings(tmp_path, blocklist_sources=sources)
    step = (
        "On a host with no internet access, copy the feed files to "
        f"`{settings.blocklist_data_dir}`. A running soc-ai loads them within about one minute."
    )
    hint = _by_name(doctor.check_blocklists(settings), "blocklists").hint
    assert hint.count(step) == 1
    assert hint.endswith("See docs/BLOCKLISTS.md.")


def test_the_hint_for_a_malware_feed_gives_a_step_with_no_internet(tmp_path: Path) -> None:
    settings = _settings(tmp_path, blocklist_sources=["tor"])
    _touch_fresh_feeds(settings)
    hint = _by_name(doctor.check_blocklists(settings), "blocklists").hint
    assert hint.startswith("Add a malware feed.")
    assert hint.count("On a host with no internet access, copy the feed files to ") == 1
    assert hint.endswith("See docs/BLOCKLISTS.md.")


# ── the time zone ────────────────────────────────────────────────────────────


def test_a_known_time_zone_passes(tmp_path: Path) -> None:
    """No doctor row named the zone of each acknowledge (panel 1.6.2, Low)."""
    row = doctor.check_time_zone(_settings(tmp_path, so_timezone="Europe/Berlin"))
    assert (row.name, row.status) == ("time zone", "PASS")
    assert row.detail == "soc-ai uses the time zone Europe/Berlin."


@pytest.mark.parametrize("zone", ["Mars/Base", "../UTC", "Europe"])
def test_an_unknown_time_zone_warns(tmp_path: Path, zone: str) -> None:
    row = doctor.check_time_zone(_settings(tmp_path, so_timezone=zone))
    assert row.status == "WARN"
    assert row.detail == f"The time zone {zone} is not known, so soc-ai uses UTC."
    assert "Set SO_TIMEZONE in .env to an IANA name, for example Europe/Berlin." in row.hint


def test_an_empty_time_zone_warns(tmp_path: Path) -> None:
    row = doctor.check_time_zone(_settings(tmp_path, so_timezone=""))
    assert row.status == "WARN"
    assert row.detail == "SO_TIMEZONE is empty, so soc-ai uses UTC."


# ── check 8: prompt assets ───────────────────────────────────────────────────


def test_check_prompt_assets_present_passes() -> None:
    """A checkout has every declared asset, so this is the control: the row is
    a PASS that names what it found rather than a bare 'ok'."""
    results = doctor.check_prompt_assets()
    row = _by_name(results, "prompt assets")
    assert row.status == "PASS"
    assert "oql primer" in row.detail
    assert "oql hunt examples" in row.detail
    assert row.hint == ""


def test_check_prompt_assets_missing_fails_and_names_the_cost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The state the deployed image was in: the primer absent, everything else
    present. FAIL, not WARN, because nothing about it degrades gracefully."""
    from soc_ai.agent import prompts

    kept = prompts.PROMPT_ASSETS[-1]
    monkeypatch.setattr(
        prompts,
        "PROMPT_ASSETS",
        (
            prompts.PromptAsset(
                name="oql primer",
                path=tmp_path / "docs" / "OQL_PRIMER.md",
                cost="every investigator, hunt and chat prompt tells the model OQL is unavailable",
            ),
            kept,
        ),
    )
    results = doctor.check_prompt_assets()
    row = _by_name(results, "prompt assets")
    assert row.status == "FAIL"
    assert "missing: oql primer" in row.detail
    assert "OQL_PRIMER.md" in row.detail  # the path, so the operator can look
    assert "OQL is unavailable" in row.detail  # what it costs, not just that it's gone
    assert f"present: {kept.name}" in row.detail
    assert "docs/" in row.hint
    assert exit_code(results) == 1


# ── admin password (dogfood 2026-10-19, H1-D5) ───────────────────────────────


async def _seed_admin(settings: Settings, password: str) -> None:
    from soc_ai.store import auth as auth_svc
    from soc_ai.store.db import make_sessionmaker

    engine = make_engine(settings)
    try:
        await run_migrations(engine)
        async with make_sessionmaker(engine)() as db:
            await auth_svc.create_user(db, "admin", password, role="admin")
    finally:
        await engine.dispose()


async def test_admin_password_row_warns_while_the_sidecar_password_is_live(
    tmp_path: Path,
) -> None:
    """Only a service-log line said the generated password was still in use."""
    from soc_ai.bootstrap_credential import bootstrap_credential_path

    settings = _settings(tmp_path, api_auth_required=True)
    await _seed_admin(settings, "generated-pw-123")
    sidecar = bootstrap_credential_path(settings)
    sidecar.write_text("generated-pw-123\n")
    [row] = await doctor.check_admin_password(settings)
    assert row.name == "admin password"
    assert row.status == "WARN"
    assert str(sidecar) in row.detail
    assert "Change password" in row.hint


async def test_admin_password_row_warns_on_the_env_bootstrap_password(tmp_path: Path) -> None:
    settings = _settings(
        tmp_path, api_auth_required=True, bootstrap_admin_password=SecretStr("env-pw-12345")
    )
    await _seed_admin(settings, "env-pw-12345")
    [row] = await doctor.check_admin_password(settings)
    assert row.status == "WARN"
    assert "BOOTSTRAP_ADMIN_PASSWORD" in row.detail


async def test_admin_password_row_passes_after_a_change(tmp_path: Path) -> None:
    """The control: the sidecar is still on disk, and the admin changed the password."""
    from soc_ai.bootstrap_credential import bootstrap_credential_path

    settings = _settings(
        tmp_path, api_auth_required=True, bootstrap_admin_password=SecretStr("env-pw-12345")
    )
    await _seed_admin(settings, "a-password-of-my-own")
    bootstrap_credential_path(settings).write_text("generated-pw-123\n")
    [row] = await doctor.check_admin_password(settings)
    assert row.status == "PASS"


async def test_admin_password_row_is_info_with_auth_off(tmp_path: Path) -> None:
    settings = _settings(tmp_path, bootstrap_admin_password=SecretStr("env-pw-12345"))
    await _seed_admin(settings, "env-pw-12345")
    [row] = await doctor.check_admin_password(settings)
    assert row.status == "INFO"


async def test_admin_password_row_is_absent_on_a_store_with_no_schema(tmp_path: Path) -> None:
    """A doctor before the first start read a raw SQL error into a FAIL row.

    The store row names a store that is not migrated. This row adds no second FAIL.
    """
    settings = _settings(tmp_path, api_auth_required=True)
    assert await doctor.check_admin_password(settings) == []


# ── backups (dogfood 2026-10-19, R5-D14) ─────────────────────────────────────


def _touch_backup(settings: Settings, *, age_h: float = 1.0) -> Path:
    import os
    import time as _time

    backups = settings.soc_ai_data_dir / "backups"
    backups.mkdir(parents=True, exist_ok=True)
    archive = backups / "soc-ai-backup-20261019T024700Z.tar.gz"
    archive.write_bytes(b"x")
    stamp = _time.time() - age_h * 3600
    os.utime(archive, (stamp, stamp))
    return archive


def test_backup_row_warns_when_no_archive_is_present(tmp_path: Path) -> None:
    """Scheduled maintenance said "The backup cron job did not run." while the
    doctor and the Setup health card stayed green."""
    settings = _settings(tmp_path)
    [row] = doctor.check_backups(settings)
    assert row.name == "backups"
    assert row.status == "WARN"
    assert "no backup archive" in row.detail
    assert str(settings.soc_ai_data_dir / "backups") in row.detail
    assert "docs/DOCKER.md" in row.hint


def test_backup_row_names_a_command_that_writes_where_it_reads(tmp_path: Path) -> None:
    """The review of 2026-11-12: the warning named no command on any page. The
    hint carries one in backticks, and the Diagnostics pane offers it to copy.
    The archive lands in the directory this check reads, with the name it globs."""
    import re

    settings = _settings(tmp_path)
    [row] = doctor.check_backups(settings)
    commands = re.findall(r"`([^`]+)`", row.hint)
    backups = str(settings.soc_ai_data_dir / "backups")
    # One command. A second one for Docker repeated the path (dogfood 2, SS-19).
    assert commands == [f"mkdir -p {backups} && cd {backups} && soc-ai backup"]
    assert "In Docker, run it in the soc-ai container." in row.hint


def test_backup_row_warns_on_an_old_archive_and_passes_a_fresh_one(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _touch_backup(settings, age_h=80)
    [old] = doctor.check_backups(settings)
    assert old.status == "WARN"
    assert "3 days old" in old.detail
    _touch_backup(settings, age_h=3)
    [fresh] = doctor.check_backups(settings)
    assert fresh.status == "PASS"


def test_backup_row_states_the_age_of_a_fresh_archive_in_minutes(tmp_path: Path) -> None:
    """An archive of one minute ago is not "1 h old".

    The row said "is 1 h old." for each archive younger than one hour, because
    the count of hours had a minimum of 1 (review 2026-12-13). Under one hour
    the row now gives the age in minutes.
    """
    from datetime import UTC, datetime, timedelta

    settings = _settings(tmp_path)
    archive = _touch_backup(settings, age_h=0)
    made = datetime.fromtimestamp(archive.stat().st_mtime, tz=UTC)
    head = f"the newest backup archive in {settings.soc_ai_data_dir / 'backups'} is"

    def detail(age: timedelta) -> str:
        [row] = doctor.check_backups(settings, now=made + age)
        assert row.status == "PASS"
        return row.detail

    assert detail(timedelta(seconds=20)) == f"{head} less than 1 min old."
    assert detail(timedelta(minutes=1)) == f"{head} 1 min old."
    assert detail(timedelta(minutes=59, seconds=59)) == f"{head} 59 min old."
    assert detail(timedelta(hours=1)) == f"{head} 1 h old."
    assert detail(timedelta(hours=5, minutes=30)) == f"{head} 5 h old."


def test_backup_row_is_info_on_a_postgres_store(tmp_path: Path) -> None:
    settings = _settings(
        tmp_path, soc_ai_database_url=SecretStr("postgresql+asyncpg://u:p@db.example.test/soc")
    )
    [row] = doctor.check_backups(settings)
    assert row.status == "INFO"
    assert "pg_dump" in row.detail


# ── run_doctor end to end (all mocked upstreams) ─────────────────────────────


async def test_run_doctor_all_green(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    await _migrate(settings)
    _touch_fresh_feeds(settings)
    _touch_backup(settings)
    listing = AsyncMock(return_value=([settings.analyst_model], None))
    probe = AsyncMock(return_value=_fitness("pass", "model passed all fitness checks"))
    with (
        patch("soc_ai.doctor.make_auth", return_value=_StubAuth()),
        patch("soc_ai.doctor.ElasticClient", return_value=_StubElastic()),
        patch("soc_ai.doctor.list_gateway_models", listing),
        patch("soc_ai.doctor.probe_model_fitness", probe),
        patch("soc_ai.doctor._classify_endpoint", return_value=("", "resolves and connects")),
        # Auth is off in these settings. A loopback listener keeps the row INFO
        # whatever this host has open on the port.
        patch("soc_ai.doctor._read_proc_net", _fake_proc([_proc_line("127.0.0.1", 8443)])),
    ):
        results = await run_doctor(settings)
    bad = [r for r in results if r.status in ("FAIL", "WARN")]
    assert not bad, f"expected all-green, got {[(r.name, r.status, r.detail) for r in bad]}"
    names = {r.name for r in results}
    assert {
        "config",
        "SO reachability",
        "ES reachability",
        "gateway reachability",
        "store",
        "store fts5",
        "security onion",
        "elasticsearch",
        "audit write grant",
        "audit chain head",
        "audit writes",
        "index pattern coverage",
        "alerts feed filter",
        "audit chain",
        "gateway",
        "analyst model",
        "model fitness",
        "egress",
        "egress: web_search",
        "gateway redaction",
        "authentication",
        "time zone",
        "blocklists",
        "backups",
        "prompt assets",
    } <= names
    assert exit_code(results) == 0


async def test_run_doctor_isolation_one_failure_never_blocks_others(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    await _migrate(settings)
    _touch_fresh_feeds(settings)
    # Gateway is DOWN and ES auth is broken — the store/SO checks still run.
    listing = AsyncMock(return_value=([], "ConnectError: connection refused"))
    probe = AsyncMock(return_value=_fitness("fail", "gateway down"))
    es_exc = AuthenticationException("unable to authenticate", None, None)
    with (
        patch("soc_ai.doctor.make_auth", return_value=_StubAuth()),
        patch("soc_ai.doctor.ElasticClient", return_value=_StubElastic(ping_exc=es_exc)),
        patch("soc_ai.doctor.list_gateway_models", listing),
        patch("soc_ai.doctor.probe_model_fitness", probe),
        patch("soc_ai.doctor._classify_endpoint", return_value=("", "resolves and connects")),
    ):
        results = await run_doctor(settings)
    assert _by_name(results, "gateway").status == "FAIL"
    assert _by_name(results, "elasticsearch").status == "FAIL"
    assert _by_name(results, "model fitness").status == "FAIL"
    # ...while unrelated checks still landed their own verdicts.
    assert _by_name(results, "store").status == "PASS"
    assert _by_name(results, "security onion").status == "PASS"
    assert _by_name(results, "blocklists").status == "PASS"
    assert exit_code(results) == 1


# ── CLI subcommand: --json shape + table + exit codes ────────────────────────


def _fixed_results() -> list[CheckResult]:
    return [
        CheckResult("config", "PASS", "settings loaded"),
        CheckResult("gateway", "FAIL", "cannot list models", hint="check LITELLM_BASE_URL"),
        CheckResult("egress", "INFO", "zero egress: yes"),
    ]


def test_cli_doctor_json_shape(capsys: pytest.CaptureFixture[str]) -> None:
    run = AsyncMock(return_value=_fixed_results())
    with patch("soc_ai.doctor.run_doctor", run):
        rc = _doctor(Namespace(json=True))
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert [r["name"] for r in payload["results"]] == ["config", "gateway", "egress"]
    assert set(payload["results"][0]) == {"name", "status", "detail", "hint"}
    assert payload["results"][1]["status"] == "FAIL"
    assert payload["results"][1]["hint"] == "check LITELLM_BASE_URL"


def test_cli_doctor_table_output_and_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    run = AsyncMock(return_value=_fixed_results())
    with patch("soc_ai.doctor.run_doctor", run):
        rc = _doctor(Namespace(json=False))
    out = capsys.readouterr().out
    assert rc == 1
    assert "PASS" in out
    assert "FAIL" in out
    assert "fix: check LITELLM_BASE_URL" in out  # hint rendered on its own line
    assert "1 passed, 0 warning(s), 1 failure(s)" in out


def test_cli_doctor_warn_only_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    results = [
        CheckResult("config", "PASS", "settings loaded"),
        CheckResult("analyst model", "WARN", "not listed", hint="maybe an alias"),
    ]
    run = AsyncMock(return_value=results)
    with patch("soc_ai.doctor.run_doctor", run):
        rc = _doctor(Namespace(json=False))
    assert rc == 0
    assert "1 warning(s)" in capsys.readouterr().out


# ── exit code: lenient by default, strict on request ─────────────────────────


def test_exit_code_is_lenient_about_warnings_by_default() -> None:
    """The default must not change. A monitor keyed on this exit status has read
    0-with-warnings as success for the life of the tool, and silently starting to
    page it would be a worse defect than the one strictness fixes."""
    results = [
        doctor.CheckResult("a", "PASS", "fine"),
        doctor.CheckResult("b", "WARN", "not fine, but not fatal"),
    ]
    assert doctor.exit_code(results) == 0


def test_strict_exit_code_fails_on_a_warning() -> None:
    """A WARN nobody's automation can see is how the band becomes decorative.
    One of the two standing warnings on the home deployment means 33 alerts a
    day never reach the queue."""
    results = [
        doctor.CheckResult("a", "PASS", "fine"),
        doctor.CheckResult("b", "WARN", "33 alerts a day never reach the queue"),
    ]
    assert doctor.exit_code(results, strict=True) == 1


def test_strict_still_exits_zero_on_a_clean_run() -> None:
    """Strictness must not invent a failure — otherwise nobody will use it."""
    results = [doctor.CheckResult("a", "PASS", "fine"), doctor.CheckResult("b", "INFO", "fyi")]
    assert doctor.exit_code(results, strict=True) == 0


def test_a_failure_exits_one_in_both_modes() -> None:
    results = [doctor.CheckResult("a", "FAIL", "broken")]
    assert doctor.exit_code(results) == 1
    assert doctor.exit_code(results, strict=True) == 1


def test_tls_check_passes_on_a_valid_ca_signed_chain(tmp_path: Path) -> None:
    ca_key, leaf_key = _key(), _key()
    ca = _cert(
        subject="Example CA",
        issuer_name="Example CA",
        issuer_key=ca_key,
        key=ca_key,
        days=3650,
        ca=True,
    )
    leaf = _cert(
        subject="soc-ai.example.test",
        issuer_name="Example CA",
        issuer_key=ca_key,
        key=leaf_key,
        days=90,
        sans=("soc-ai.example.test",),
    )
    cert_path, key_path = _write(tmp_path, [leaf, ca], leaf_key)
    settings = _settings(tmp_path, soc_ai_tls_cert=cert_path, soc_ai_tls_key=key_path)
    row = _by_name(doctor.check_tls(settings, now=NOW), "tls")
    assert row.status == "PASS"
    assert "soc-ai.example.test" in row.detail and "90 days" in row.detail


def test_tls_check_warns_on_self_signed_and_on_thirty_days(tmp_path: Path) -> None:
    key = _key()
    cert = _cert(
        subject="soc-ai.example.test",
        issuer_name="soc-ai.example.test",
        issuer_key=key,
        key=key,
        days=20,
    )
    cert_path, key_path = _write(tmp_path, [cert], key)
    settings = _settings(tmp_path, soc_ai_tls_cert=cert_path, soc_ai_tls_key=key_path)
    row = _by_name(doctor.check_tls(settings, now=NOW), "tls")
    assert row.status == "WARN"
    assert "self-signed" in row.detail and "20 days" in row.detail
    assert "proxy" in row.hint
    assert "soc-ai loads the files at start. After a swap, restart soc-ai." in row.hint


def test_tls_check_reads_a_self_signed_certificate_with_nothing_else_wrong_as_info(
    tmp_path: Path,
) -> None:
    key = _key()
    cert = _cert(
        subject="soc-ai.example.test",
        issuer_name="soc-ai.example.test",
        issuer_key=key,
        key=key,
        days=200,
    )
    cert_path, key_path = _write(tmp_path, [cert], key)
    settings = _settings(tmp_path, soc_ai_tls_cert=cert_path, soc_ai_tls_key=key_path)
    row = _by_name(doctor.check_tls(settings, now=NOW), "tls")
    assert row.status == "INFO"
    assert row.detail.endswith("Browsers warn on it. The proxy path gives a trusted certificate.")


def test_tls_check_warns_when_a_trusted_block_is_every_address(tmp_path: Path) -> None:
    for block in ("0.0.0.0/0", "::/0"):
        settings = _settings(
            tmp_path,
            soc_ai_tls_cert=None,
            soc_ai_tls_key=None,
            proxy_trusted_ips=["172.16.0.0/12", block],
            soc_ai_host="127.0.0.1",
        )
        rows = [r for r in doctor.check_tls(settings) if r.name == "tls" and r.status == "WARN"]
        assert len(rows) == 1, block
        assert rows[0].detail == (
            "PROXY_TRUSTED_IPS trusts every address. Any client can forge the forwarded headers."
        )
    narrow = _settings(
        tmp_path,
        soc_ai_tls_cert=None,
        soc_ai_tls_key=None,
        proxy_trusted_ips=["172.16.0.0/12", "10.0.0.1"],
        soc_ai_host="127.0.0.1",
    )
    assert not [r for r in doctor.check_tls(narrow) if r.status == "WARN"]


def test_tls_check_fails_on_an_expired_certificate_or_a_wrong_key(tmp_path: Path) -> None:
    key, other = _key(), _key()
    cert = _cert(
        subject="soc-ai.example.test",
        issuer_name="soc-ai.example.test",
        issuer_key=key,
        key=key,
        days=-2,
    )
    cert_path, key_path = _write(tmp_path, [cert], other)
    settings = _settings(tmp_path, soc_ai_tls_cert=cert_path, soc_ai_tls_key=key_path)
    row = _by_name(doctor.check_tls(settings, now=NOW), "tls")
    assert row.status == "FAIL"
    assert "expired" in row.detail and "does not match" in row.detail
    assert "soc-ai loads the files at start. After a swap, restart soc-ai." in row.hint


def test_tls_check_reads_the_proxy_path_as_info_and_a_bare_bind_as_warn(tmp_path: Path) -> None:
    behind = _settings(
        tmp_path,
        soc_ai_tls_cert=None,
        soc_ai_tls_key=None,
        proxy_trusted_ips=["172.16.0.0/12"],
        soc_ai_host="0.0.0.0",
    )
    row = _by_name(doctor.check_tls(behind), "tls")
    assert row.status == "INFO" and "172.16.0.0/12" in row.detail
    assert row.detail.endswith(
        "Confirm SOC_AI_BIND=127.0.0.1 so port 8443 stays on the host loopback."
    )
    bare = _settings(
        tmp_path,
        soc_ai_tls_cert=None,
        soc_ai_tls_key=None,
        proxy_trusted_ips=[],
        soc_ai_host="0.0.0.0",
    )
    row = _by_name(doctor.check_tls(bare), "tls")
    assert row.status == "WARN" and "plain HTTP" in row.detail
    local = _settings(
        tmp_path,
        soc_ai_tls_cert=None,
        soc_ai_tls_key=None,
        proxy_trusted_ips=[],
        soc_ai_host="127.0.0.1",
    )
    assert _by_name(doctor.check_tls(local), "tls").status == "INFO"


def test_tls_off_row_reads_the_real_listener_not_the_configured_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The systemd unit binds 0.0.0.0 while the setting keeps its loopback default.

    The row names the listener it finds. The control: a loopback listener
    under a wildcard setting reads INFO, because the socket is the fact.
    """
    local_setting = _settings(
        tmp_path,
        soc_ai_tls_cert=None,
        soc_ai_tls_key=None,
        proxy_trusted_ips=[],
        soc_ai_host="127.0.0.1",
    )
    monkeypatch.setattr(
        doctor, "listening_addresses", lambda port, read=None: (["0.0.0.0:8443"], [])
    )
    row = _by_name(doctor.check_tls(local_setting), "tls")
    assert row.status == "WARN" and "0.0.0.0" in row.detail

    wildcard_setting = _settings(
        tmp_path,
        soc_ai_tls_cert=None,
        soc_ai_tls_key=None,
        proxy_trusted_ips=[],
        soc_ai_host="0.0.0.0",
    )
    monkeypatch.setattr(
        doctor, "listening_addresses", lambda port, read=None: (["127.0.0.1:8443"], [])
    )
    assert _by_name(doctor.check_tls(wildcard_setting), "tls").status == "INFO"


# ── authentication: the start warning and the doctor row (range M3) ──────────
#
# The start line read SOC_AI_HOST, which defaults to 127.0.0.1, and said
# "loopback bind 127.0.0.1" on a range where the systemd unit passed
# --host 0.0.0.0 to uvicorn and a remote browser used the API with no login.

_HEADER = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode"
)


def _proc_line(addr: str, port: int, state: str = "0A") -> str:
    """One /proc/net/tcp row, encoded the way the kernel prints it on this host."""
    import ipaddress
    import struct

    raw = ipaddress.ip_address(addr).packed
    words = struct.unpack("=" + "I" * (len(raw) // 4), raw)
    local = "".join(f"{w:08X}" for w in words)
    remote = "0" * len(local)
    return (
        f"   0: {local}:{port:04X} {remote}:0000 {state} 00000000:00000000 "
        "00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0"
    )


def _fake_proc(tcp: list[str], tcp6: list[str] | None = None) -> Any:
    tables = {
        "/proc/net/tcp": "\n".join([_HEADER, *tcp]),
        "/proc/net/tcp6": "\n".join([_HEADER, *(tcp6 or [])]),
    }

    def _read(path: str) -> str:
        return tables[path]

    return _read


def test_authentication_row_on_passes(tmp_path: Path) -> None:
    settings = _settings(tmp_path, api_auth_required=True)
    [row] = doctor.check_authentication(settings, read=_fake_proc([]), in_container=False)
    assert (row.status, row.detail) == ("PASS", "on. Each API call needs a session or a token.")


def test_authentication_row_off_with_a_loopback_listener_is_info(tmp_path: Path) -> None:
    settings = _settings(tmp_path, soc_ai_port=8443)
    read = _fake_proc(
        # Negative controls: a wildcard listener on another port, and a wildcard
        # socket on the port that is not in LISTEN state. Neither carries the API.
        [
            _proc_line("127.0.0.1", 8443),
            _proc_line("0.0.0.0", 22),
            _proc_line("0.0.0.0", 8443, state="01"),
        ],
        [_proc_line("::1", 8443)],
    )
    [row] = doctor.check_authentication(settings, read=read, in_container=False)
    assert row.status == "INFO"
    assert row.detail == (
        "off. Port 8443 listens on 127.0.0.1:8443, [::1]:8443 only. Only this host can "
        "call the API."
    )


@pytest.mark.parametrize(
    ("tcp", "tcp6", "shown"),
    [
        ([_proc_line("0.0.0.0", 8443)], [], "0.0.0.0:8443"),
        ([], [_proc_line("::", 8443)], "[::]:8443"),
        ([_proc_line("127.0.0.1", 8443), _proc_line("192.0.2.10", 8443)], [], "192.0.2.10:8443"),
    ],
)
def test_authentication_row_off_with_a_network_listener_warns(
    tmp_path: Path, tcp: list[str], tcp6: list[str], shown: str
) -> None:
    settings = _settings(tmp_path, soc_ai_port=8443, soc_ai_host="127.0.0.1")
    [row] = doctor.check_authentication(settings, read=_fake_proc(tcp, tcp6), in_container=False)
    assert row.status == "WARN"
    assert row.detail.startswith("off. Port 8443 listens on ")
    assert shown in row.detail
    assert "with no login" in row.detail
    assert "API_AUTH_REQUIRED=true" in row.hint


def test_authentication_row_off_in_a_container_names_the_published_port(tmp_path: Path) -> None:
    settings = _settings(tmp_path, soc_ai_port=8443)
    read = _fake_proc([_proc_line("0.0.0.0", 8443)])
    [row] = doctor.check_authentication(settings, read=read, in_container=True)
    assert row.status == "WARN"
    assert "The port that the host publishes sets the reach. See SOC_AI_BIND." in row.detail


def test_authentication_row_off_with_no_listener_warns(tmp_path: Path) -> None:
    settings = _settings(tmp_path, soc_ai_port=8443)
    read = _fake_proc([_proc_line("0.0.0.0", 22)])
    [row] = doctor.check_authentication(settings, read=read, in_container=False)
    assert row.status == "WARN"
    assert row.detail.startswith("off. No socket on this host listens on port 8443.")


def test_authentication_row_off_fails_soft_when_proc_is_unreadable(tmp_path: Path) -> None:
    settings = _settings(tmp_path, soc_ai_port=8443)

    def _denied(path: str) -> str:
        raise PermissionError(13, "Permission denied", path)

    [row] = doctor.check_authentication(settings, read=_denied, in_container=False)
    assert row.status == "WARN"
    assert row.detail.startswith("off. soc-ai could not read the listening sockets:")
    assert "Permission denied" in row.detail
    assert "ss -ltn" in row.hint


def test_authentication_row_reads_tcp_alone_when_ipv6_is_off(tmp_path: Path) -> None:
    """A host with IPv6 off has no tcp6 table. One missing table is not an error."""
    settings = _settings(tmp_path, soc_ai_port=8443)
    base = _fake_proc([_proc_line("0.0.0.0", 8443)])

    def _no_tcp6(path: str) -> str:
        if path.endswith("tcp6"):
            raise FileNotFoundError(2, "No such file or directory", path)
        return str(base(path))

    [row] = doctor.check_authentication(settings, read=_no_tcp6, in_container=False)
    assert row.status == "WARN" and "0.0.0.0:8443" in row.detail


def test_authentication_rows_carry_no_dash(tmp_path: Path) -> None:
    settings = _settings(tmp_path, soc_ai_port=8443)
    for read in (_fake_proc([]), _fake_proc([_proc_line("0.0.0.0", 8443)])):
        for container in (False, True):
            [row] = doctor.check_authentication(settings, read=read, in_container=container)
            assert "—" not in row.detail + row.hint
            assert "–" not in row.detail + row.hint


def test_start_warning_says_nothing_about_the_bind_it_cannot_see(tmp_path: Path) -> None:
    """The systemd path: SOC_AI_HOST holds its 127.0.0.1 default, uvicorn binds 0.0.0.0."""
    from soc_ai.main import auth_off_warning

    settings = _settings(tmp_path, soc_ai_host="127.0.0.1")
    line = auth_off_warning(settings, environ={})
    assert line is not None
    assert line.startswith("API_AUTH_REQUIRED=false. Authentication is off.")
    assert "The bind is the server's." in line
    assert "loopback" not in line and "127.0.0.1" not in line
    assert "—" not in line and "–" not in line


def test_start_warning_names_the_bind_that_soc_ai_serve_hands_over(tmp_path: Path) -> None:
    from soc_ai.config import SERVE_BIND_ENV
    from soc_ai.main import auth_off_warning

    settings = _settings(tmp_path)
    loop = auth_off_warning(settings, environ={SERVE_BIND_ENV: "127.0.0.1:8443"})
    wide = auth_off_warning(settings, environ={SERVE_BIND_ENV: "0.0.0.0:8443"})
    six = auth_off_warning(settings, environ={SERVE_BIND_ENV: "[::]:8443"})
    assert loop is not None and "binds to 127.0.0.1:8443. Only this host can reach it." in loop
    assert wide is not None and "binds to 0.0.0.0:8443. Other hosts can reach" in wide
    assert six is not None and "Other hosts can reach" in six
    assert auth_off_warning(_settings(tmp_path, api_auth_required=True), environ={}) is None


def test_soc_ai_serve_hands_its_bind_to_the_app(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import uvicorn
    from soc_ai import cli
    from soc_ai.config import SERVE_BIND_ENV

    monkeypatch.setenv(SERVE_BIND_ENV, "stale")
    settings = _settings(tmp_path, soc_ai_host="0.0.0.0", soc_ai_port=9443)
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    seen: dict[str, Any] = {}
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: seen.update(kw))
    assert cli._serve(Namespace()) == 0
    assert os.environ[SERVE_BIND_ENV] == "0.0.0.0:9443"
    assert seen["host"] == "0.0.0.0" and seen["port"] == 9443


# ── grid tls (range dogfood C9) ────────────────────────────────────────────────


def test_grid_tls_row_states_each_setting_that_is_off(tmp_path: Path) -> None:
    [es_only] = doctor.check_grid_tls(_settings(tmp_path, es_verify_ssl=False, so_verify_ssl=True))
    assert (es_only.name, es_only.status) == ("grid tls", "INFO")
    assert es_only.detail == (
        "TLS verification to the grid is off. ES_VERIFY_SSL is false. soc-ai accepts any "
        "certificate from the grid."
    )
    [both] = doctor.check_grid_tls(_settings(tmp_path, es_verify_ssl=False, so_verify_ssl=False))
    assert "ES_VERIFY_SSL and SO_VERIFY_SSL are false." in both.detail
    assert "—" not in both.detail and "–" not in both.detail


def test_grid_tls_row_is_absent_when_verification_is_on(tmp_path: Path) -> None:
    """Negative control: a verified grid gets no row."""
    assert doctor.check_grid_tls(_settings(tmp_path, es_verify_ssl=True, so_verify_ssl=True)) == []


async def test_grid_tls_row_sits_under_the_grid_row(tmp_path: Path) -> None:
    settings = _settings(tmp_path, es_verify_ssl=False)
    await _migrate(settings)
    _touch_fresh_feeds(settings)
    with (
        patch("soc_ai.doctor.make_auth", return_value=_StubAuth()),
        patch("soc_ai.doctor.ElasticClient", return_value=_StubElastic()),
        patch("soc_ai.doctor.list_gateway_models", AsyncMock(return_value=([], None))),
        patch("soc_ai.doctor._classify_endpoint", return_value=("", "resolves and connects")),
        patch("soc_ai.doctor._read_proc_net", _fake_proc([])),
    ):
        results = await run_doctor(settings, include_fitness=False)
    names = [r.name for r in results]
    assert names.index("grid tls") == names.index("elasticsearch") + 1
    assert names.count("grid tls") == 1
