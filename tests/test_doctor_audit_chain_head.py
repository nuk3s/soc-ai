"""The "audit chain head" row of the doctor reads the head as the logger does.

Review 3, R16b: a failed first read of the audit chain head no longer starts
the chain at genesis. Only a 404 does. Any other error defers the record, so
a 403 for an ES identity with no read privilege on the audit index stops each
acknowledge, escalation and comment while ``audit_fail_closed`` is on. Before
the change, the logger started a new chain at genesis and each action went on.

The owner kept the change and asked for a doctor row that meets the same
error before an upgrade. The row makes the call of the logger
(:func:`soc_ai.audit.logger.read_chain_head`) and FAILS on a 403 with the
missing privilege and the fix.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from unittest.mock import patch

import pytest
from elastic_transport import ConnectionError as TransportConnectionError
from elasticsearch import AuthorizationException, NotFoundError
from soc_ai import doctor
from soc_ai.audit.logger import AuditLogger, AuditWriteError, audit_index_name
from soc_ai.audit.write_health import AUDIT_STOPS
from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient

from tests.es_doubles import _meta
from tests.test_audit_monthly_index import _DEC_01, _event, _FullGrid, _search_fails

_PATTERN = "soc-ai-audit-*"


def _denied() -> AuthorizationException:
    return AuthorizationException(
        "security_exception",
        meta=_meta(403),
        body={"error": {"type": "security_exception"}, "status": 403},
    )


class _Security:
    def __init__(self, read: bool | None) -> None:
        self._read = read
        self.calls: list[dict[str, Any]] = []

    async def has_privileges(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        if self._read is None:
            raise RuntimeError("security disabled")
        name = kwargs["index"][0]["names"][0]
        return {"has_all_requested": self._read, "index": {name: {"read": self._read}}}


class _Inner:
    """The raw client of the probe: one scripted head search and the security API."""

    def __init__(
        self,
        *,
        answer: dict[str, Any] | None = None,
        error: BaseException | None = None,
        read: bool | None = True,
    ) -> None:
        self._answer = answer if answer is not None else _hits()
        self._error = error
        self.security = _Security(read)
        self.searches: list[dict[str, Any]] = []

    async def search(self, **kwargs: Any) -> dict[str, Any]:
        self.searches.append(kwargs)
        if self._error is not None:
            raise self._error
        return self._answer


class _Probe:
    def __init__(self, inner: _Inner) -> None:
        self._client = inner
        self.closed = False

    async def aclose(self) -> None:
        self.closed = True


def _hits(*sources: dict[str, Any], failed: int = 0) -> dict[str, Any]:
    return {
        "_shards": {"total": 2, "successful": 2 - failed, "failed": failed},
        "hits": {"hits": [{"_source": s} for s in sources]},
    }


async def _row(
    monkeypatch: pytest.MonkeyPatch, settings: Settings, inner: _Inner
) -> tuple[doctor.CheckResult, _Probe]:
    probe = _Probe(inner)
    monkeypatch.setattr("soc_ai.doctor.ElasticClient", lambda _s: probe)
    return await doctor.check_audit_chain_head(settings), probe


async def test_a_403_fails_the_row_with_the_read_privilege_and_the_fix(
    monkeypatch: pytest.MonkeyPatch, settings_kratos: Settings
) -> None:
    assert settings_kratos.audit_fail_closed is True
    row, probe = await _row(monkeypatch, settings_kratos, _Inner(error=_denied()))
    assert row.name == "audit chain head"
    assert row.status == "FAIL"
    assert f"has no read privilege on {_PATTERN}" in row.detail
    assert "403" in row.detail
    # Under fail-closed the row states that each action stops.
    assert AUDIT_STOPS in row.detail
    assert f"read privilege on {_PATTERN}" in row.hint
    assert "scripts/setup-audit-index.sh" in row.hint
    assert probe.closed


async def test_a_403_without_fail_closed_states_the_lost_records(
    monkeypatch: pytest.MonkeyPatch, settings_kratos: Settings
) -> None:
    settings = settings_kratos.model_copy(update={"audit_fail_closed": False})
    row, _probe = await _row(monkeypatch, settings, _Inner(error=_denied()))
    assert row.status == "FAIL"
    # The doctor has its own words: the queue of waiting records has a limit.
    assert doctor._AUDIT_WAITS in row.detail
    assert AUDIT_STOPS not in row.detail


async def test_the_row_and_the_logger_send_the_same_head_search(
    monkeypatch: pytest.MonkeyPatch, settings_kratos: Settings
) -> None:
    """The row reads the head with the call of the logger, so both meet one error."""
    grid = _FullGrid(free_shards=5)
    sent: list[dict[str, Any]] = []
    real_search = grid.search

    async def search(**kw: Any) -> dict[str, Any]:
        sent.append(kw)
        return await real_search(**kw)

    grid.search = search  # type: ignore[method-assign]
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=grid):
        row = await doctor.check_audit_chain_head(settings_kratos)
        audit = AuditLogger(settings_kratos, ElasticClient(settings_kratos))
        await audit.log(_event(0, _DEC_01), mutating=True)
    assert row.status == "PASS", row
    assert len(sent) >= 2
    assert sent[0] == sent[1]
    assert sent[0]["index"] == _PATTERN


async def test_the_403_that_fails_the_row_stops_an_action_of_the_logger(
    settings_kratos: Settings,
) -> None:
    """The same 403 on the head search stops a mutating action under fail-closed."""
    grid = _FullGrid(free_shards=5)
    _search_fails(grid, _denied(), 10)
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=grid):
        audit = AuditLogger(settings_kratos, ElasticClient(settings_kratos))
    with pytest.raises(AuditWriteError) as excinfo:
        await audit.log(_event(0, _DEC_01), mutating=True)
    assert excinfo.value.failure == "auth"
    assert not grid.store.get("soc-ai-audit-2026.12")


async def test_a_head_passes_the_row(
    monkeypatch: pytest.MonkeyPatch, settings_kratos: Settings
) -> None:
    inner = _Inner(answer=_hits({"seq": 41, "hash": "ab" * 32}))
    row, probe = await _row(monkeypatch, settings_kratos, inner)
    assert row.status == "PASS"
    assert "seq 41" in row.detail
    # A found head needs no privilege read.
    assert inner.security.calls == []
    assert probe.closed


async def test_a_missing_audit_index_passes_the_row(
    monkeypatch: pytest.MonkeyPatch, settings_kratos: Settings
) -> None:
    """Negative control: a 404 is an empty log, and the logger starts at genesis."""
    error = NotFoundError("index_not_found_exception", meta=_meta(404), body={})
    row, _probe = await _row(monkeypatch, settings_kratos, _Inner(error=error))
    assert row.status == "PASS"
    assert "starts the chain" in row.detail


async def test_an_empty_answer_with_no_read_privilege_fails_the_row(
    monkeypatch: pytest.MonkeyPatch, settings_kratos: Settings
) -> None:
    """A search on a pattern can leave out each index that the identity cannot read."""
    inner = _Inner(answer=_hits(), read=False)
    row, _probe = await _row(monkeypatch, settings_kratos, inner)
    assert row.status == "FAIL"
    assert f"has no read privilege on {_PATTERN}" in row.detail
    assert "scripts/setup-audit-index.sh" in row.hint
    asked = inner.security.calls[0]["index"][0]
    assert asked["privileges"] == ["read"]
    assert asked["names"] == [audit_index_name("soc-ai-audit", datetime.now(tz=UTC))]


async def test_an_empty_answer_with_the_read_privilege_passes_the_row(
    monkeypatch: pytest.MonkeyPatch, settings_kratos: Settings
) -> None:
    row, _probe = await _row(monkeypatch, settings_kratos, _Inner(answer=_hits(), read=True))
    assert row.status == "PASS"
    assert "No audit record exists yet" in row.detail


async def test_an_empty_answer_with_an_unknown_privilege_passes_the_row(
    monkeypatch: pytest.MonkeyPatch, settings_kratos: Settings
) -> None:
    """The audit write grant row states a failed privilege read."""
    row, _probe = await _row(monkeypatch, settings_kratos, _Inner(answer=_hits(), read=None))
    assert row.status == "PASS"


async def test_a_grid_that_does_not_answer_warns(
    monkeypatch: pytest.MonkeyPatch, settings_kratos: Settings
) -> None:
    error = TransportConnectionError("connection refused")
    row, _probe = await _row(monkeypatch, settings_kratos, _Inner(error=error))
    assert row.status == "WARN"
    assert "writes no audit record until the grid answers" in row.detail


async def test_a_partial_read_warns(
    monkeypatch: pytest.MonkeyPatch, settings_kratos: Settings
) -> None:
    row, _probe = await _row(monkeypatch, settings_kratos, _Inner(answer=_hits(failed=1)))
    assert row.status == "WARN"
    assert "only part of" in row.detail
