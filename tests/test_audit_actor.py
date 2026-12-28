"""The audit records of an investigation name who started it (panel of 1.6.2, M14).

The pipeline wrote each record with ``"user": "unknown"``, although the store
row of the same investigation named the analyst. These tests drive the real
pipeline, the real runner, and the SSE route, and read what reached the audit
logger.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.agent.orchestrator import StepEvent
from soc_ai.api import runner
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.triage_models import TriageReport

from tests.test_agent import _make_ctx, _run_synth_first, _strong_benign_candidate
from tests.test_analyst_verdict_guard import _rerun

ADMIN_PW = "test-actor-pw"


class _Audit:
    """An audit logger that keeps the kind and the user of each record."""

    def __init__(self) -> None:
        self.rows: list[tuple[str, str]] = []

    async def log_kind(
        self,
        _session_id: str,
        kind: str,
        _payload: dict[str, Any],
        *,
        user: str = "unknown",
        **_k: Any,
    ) -> None:
        self.rows.append((kind, user))


def _report() -> TriageReport:
    return TriageReport(
        verdict="false_positive",
        confidence=0.95,
        summary="benign",
        citations=["alert.severity_label"],
    )


def _state() -> Any:
    def no_store() -> Any:
        raise RuntimeError("no store in this test")

    return SimpleNamespace(
        db_sessionmaker=no_store, settings=SimpleNamespace(investigation_run_timeout_s=60)
    )


def _through_the_runner(started_by: str) -> Any:
    """``investigate`` as the callers reach it: through the real ``run_recorded``."""

    async def run(alert_id: str, *, ctx: Any) -> AsyncIterator[Any]:
        async for name, data in runner.run_recorded(
            _state(), ctx=ctx, alert_id=alert_id, started_by=started_by
        ):
            yield SimpleNamespace(kind=name, payload=data)

    return run


async def _recorded(settings: Settings, started_by: str) -> _Audit:
    """One investigation through the real runner and the real pipeline."""
    ctx = _make_ctx(settings)
    audit = _Audit()
    ctx.audit = audit  # type: ignore[assignment]
    with patch("tests.test_agent.investigate", _through_the_runner(started_by)):
        await _run_synth_first(ctx, report=_report(), candidate=_strong_benign_candidate())
    return audit


@pytest.mark.asyncio
@pytest.mark.parametrize("started_by", ["admin", "auto-triage:scheduler"])
async def test_each_record_names_who_started_the_investigation(
    settings_kratos: Settings, started_by: str
) -> None:
    audit = await _recorded(settings_kratos, started_by)
    kinds = {kind for kind, _user in audit.rows}
    assert {"enriched_alert_context", "triage_report", "done"} <= kinds
    assert {user for _kind, user in audit.rows} == {started_by}


@pytest.mark.asyncio
async def test_a_name_that_looks_like_a_date_goes_in_as_quoted_text(
    settings_kratos: Settings,
) -> None:
    """The grid reads a first value such as 2026-12-13 as a date, see index_safe_text."""
    audit = await _recorded(settings_kratos, "2026-12-13")
    assert {user for _kind, user in audit.rows} == {'"2026-12-13"'}


@pytest.mark.asyncio
async def test_the_automatic_acknowledge_never_names_the_analyst(settings_kratos: Settings) -> None:
    """No person made that acknowledge, so each record of it stays with auto-ack."""
    audit = _Audit()

    def ctx_with_audit(settings: Settings, _maker: Any) -> Any:
        ctx = _make_ctx(settings)
        ctx.audit = audit  # type: ignore[assignment]
        return ctx

    with (
        patch("tests.test_analyst_verdict_guard._ctx", ctx_with_audit),
        patch("tests.test_analyst_verdict_guard.investigate", _through_the_runner("admin")),
    ):
        _events, write, _inv, _synth = await _rerun(settings_kratos, None)
    write.assert_awaited_once()
    users: dict[str, set[str]] = {}
    for kind, user in audit.rows:
        users.setdefault(kind, set()).add(user)
    assert users["auto_ack"] == {"auto-ack"}
    assert users["triage_report"] == {"admin"}
    assert users["done"] == {"admin"}


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[tuple[TestClient, list[Any]]]:
    settings = settings_kratos.model_copy(update={"bootstrap_admin_password": SecretStr(ADMIN_PW)})
    seen: list[Any] = []

    async def fake_investigate(
        alert_id: str, *, ctx: Any, allow_so_writes: bool = True
    ) -> AsyncIterator[StepEvent]:
        seen.append(getattr(ctx, "actor", None))
        yield StepEvent(kind="done", session_id="s", sequence=1, payload={"alert_id": alert_id})

    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
        patch("soc_ai.api.routes.investigate", fake_investigate),
        TestClient(create_app()) as test_client,
    ):
        test_client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW})
        test_client.headers["Origin"] = "http://testserver"
        yield test_client, seen


def test_the_stream_route_gives_the_signed_in_name_to_the_pipeline(
    client: tuple[TestClient, list[Any]],
) -> None:
    test_client, seen = client
    with test_client.stream("POST", "/investigate", json={"alert_id": "es-123"}) as resp:
        assert resp.status_code == 200
        for _chunk in resp.iter_text():
            pass
    assert seen == ["admin"]
