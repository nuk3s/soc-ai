"""Audit fail-closed wiring on the SO-mutating write path (execute_write_tool).

Covers the requirement that a mutating action is aborted BEFORE touching
Security Onion when its audit record can't be written and ``audit_fail_closed``
is on — and proceeds (fail-open) when the setting is off.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from soc_ai.audit.logger import AuditLogger
from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.tools._registry import ToolSpec
from soc_ai.tools.write_exec import SYSTEMIC_AUDIT, execute_write_tool, systemic_failure

from tests.es_doubles import CreateSemantics


class _ES:
    """ES double whose index() raises (simulated audit-index outage)."""

    def __init__(self, *, index_fails: bool) -> None:
        self.index_fails = index_fails
        self.indexed: list[dict[str, Any]] = []
        self.created = CreateSemantics()
        self.indices = AsyncMock()

    async def index(
        self,
        *,
        index: str,
        body: dict[str, Any],
        id: str | None = None,
        op_type: str | None = None,
    ) -> None:
        if self.index_fails:
            raise RuntimeError("audit ES down")
        self.created.claim(index, id, op_type, body)
        self.indexed.append(body)

    async def mget(self, *, index: str, ids: list[str]) -> dict[str, Any]:
        return self.created.mget(index, ids)

    async def search(self, *, index: str, body: dict[str, Any]) -> dict[str, Any]:
        return {"hits": {"hits": []}}  # start from genesis


def _audit(es: _ES, settings: Settings) -> AuditLogger:
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=es):
        elastic = ElasticClient(settings)
    return AuditLogger(settings, elastic)


def _fake_ack_tool(executed: list[str]):
    """A fake ack_alert tool that records when the SO write actually runs."""

    async def fn(alert_id: str, *, auth: Any = None, settings: Any = None) -> dict[str, Any]:
        executed.append(alert_id)
        return {"acknowledged": True}

    return ToolSpec(name="ack_alert", read_only=False, description="", func=fn)


@pytest.mark.asyncio
async def test_fail_closed_aborts_so_write(settings_kratos: Settings) -> None:
    """audit_fail_closed=True + audit write fails ⇒ error returned, SO not touched."""
    settings = settings_kratos.model_copy(update={"audit_fail_closed": True})
    es = _ES(index_fails=True)
    audit = _audit(es, settings)
    executed: list[str] = []

    with patch("soc_ai.tools.write_exec.get_tool", return_value=_fake_ack_tool(executed)):
        result, error = await execute_write_tool(
            "ack_alert",
            {"alert_id": "es-1"},
            auth=AsyncMock(),
            settings=settings,
            audit=audit,
        )

    assert result is None
    # The text is a sentence for the analyst (walk 2026-12-12). It said
    # "aborted: audit write failed; ...". The typed cause tells the callers.
    assert error is not None and systemic_failure(error) == SYSTEMIC_AUDIT
    assert "so it stopped the action. Nothing changed in Security Onion." in error
    assert executed == []  # the SO state change NEVER ran


@pytest.mark.asyncio
async def test_fail_open_proceeds_when_setting_off(settings_kratos: Settings) -> None:
    """audit_fail_closed=False + audit write fails ⇒ SO write still proceeds."""
    settings = settings_kratos.model_copy(update={"audit_fail_closed": False})
    es = _ES(index_fails=True)
    audit = _audit(es, settings)
    executed: list[str] = []

    with patch("soc_ai.tools.write_exec.get_tool", return_value=_fake_ack_tool(executed)):
        result, error = await execute_write_tool(
            "ack_alert",
            {"alert_id": "es-1"},
            auth=AsyncMock(),
            settings=settings,
            audit=audit,
        )

    assert error is None
    assert result == {"acknowledged": True}
    assert executed == ["es-1"]  # SO write happened despite the audit failure


@pytest.mark.asyncio
async def test_no_audit_logger_is_unaudited_passthrough(settings_kratos: Settings) -> None:
    """Without an audit logger the path behaves exactly as before (no abort)."""
    settings = settings_kratos.model_copy(update={"audit_fail_closed": True})
    executed: list[str] = []
    with patch("soc_ai.tools.write_exec.get_tool", return_value=_fake_ack_tool(executed)):
        _result, error = await execute_write_tool(
            "ack_alert",
            {"alert_id": "es-1"},
            auth=AsyncMock(),
            settings=settings,
            audit=None,
        )
    assert error is None
    assert executed == ["es-1"]


@pytest.mark.asyncio
async def test_successful_audit_then_so_write_records_both(settings_kratos: Settings) -> None:
    """When ES is healthy, both the intent and result audit records are written."""
    settings = settings_kratos.model_copy(update={"audit_fail_closed": True})
    es = _ES(index_fails=False)
    audit = _audit(es, settings)
    executed: list[str] = []
    with patch("soc_ai.tools.write_exec.get_tool", return_value=_fake_ack_tool(executed)):
        _result, error = await execute_write_tool(
            "ack_alert",
            {"alert_id": "es-1"},
            auth=AsyncMock(),
            settings=settings,
            audit=audit,
        )
    assert error is None
    assert executed == ["es-1"]
    phases = [d["payload"]["phase"] for d in es.indexed]
    assert phases == ["intent", "result"]
    # The intent record is the mutating one and carries the hash chain.
    assert es.indexed[0]["seq"] == 0
    assert es.indexed[0]["hash"] is not None


@pytest.mark.asyncio
async def test_audit_records_resolved_approver(settings_kratos: Settings) -> None:
    """A write's audit events carry the resolved approver in ``approved_by``."""
    settings = settings_kratos.model_copy(update={"audit_fail_closed": True})
    es = _ES(index_fails=False)
    audit = _audit(es, settings)
    executed: list[str] = []
    with patch("soc_ai.tools.write_exec.get_tool", return_value=_fake_ack_tool(executed)):
        _result, error = await execute_write_tool(
            "ack_alert",
            {"alert_id": "es-1"},
            auth=AsyncMock(),
            settings=settings,
            audit=audit,
            user="token:analyst-jane",
        )
    assert error is None
    # Both intent + result records attribute the write to the resolved caller.
    assert [d["approved_by"] for d in es.indexed] == [
        "token:analyst-jane",
        "token:analyst-jane",
    ]
    assert [d["user"] for d in es.indexed] == ["token:analyst-jane", "token:analyst-jane"]


@pytest.mark.asyncio
async def test_audit_records_anonymous_when_unauthenticated(
    settings_kratos: Settings,
) -> None:
    """A no-auth write records ``approved_by="anonymous"`` (not the bare default)."""
    settings = settings_kratos.model_copy(update={"audit_fail_closed": True})
    es = _ES(index_fails=False)
    audit = _audit(es, settings)
    executed: list[str] = []
    with patch("soc_ai.tools.write_exec.get_tool", return_value=_fake_ack_tool(executed)):
        # No `user=` passed → defaults to "unknown"; normalized to "anonymous".
        _result, error = await execute_write_tool(
            "ack_alert",
            {"alert_id": "es-1"},
            auth=AsyncMock(),
            settings=settings,
            audit=audit,
        )
    assert error is None
    assert all(d["approved_by"] == "anonymous" for d in es.indexed)


@pytest.mark.asyncio
async def test_transport_error_is_returned_not_raised(settings_kratos: Settings) -> None:
    """An unreachable SO surfaces as the ``error`` string, not as a raise.

    The tool's own SO call fails at the transport layer (httpx never gets a
    response), which is exactly the case the ``(result, error)`` contract
    exists for: the endpoint renders ``error`` rather than answering a 500.
    """
    auth = AsyncMock()
    auth.request = AsyncMock(side_effect=httpx.ConnectError("boom"))
    result, error = await execute_write_tool(
        "ack_alert",
        {"alert_id": "abcdefgh"},
        auth=auth,
        settings=settings_kratos,
    )
    assert result is None
    assert error is not None
    assert "ConnectError" in error
    assert "boom" in error


@pytest.mark.asyncio
async def test_non_string_arg_is_returned_not_raised(settings_kratos: Settings) -> None:
    """A model-authored ``null`` for a string argument is a tool failure, not a raise."""
    auth = AsyncMock()
    result, error = await execute_write_tool(
        "escalate_to_case",
        {"alert_id": "abcdefgh", "case_title": None, "case_description": "why"},
        auth=auth,
        settings=settings_kratos,
    )
    assert result is None
    assert error is not None
    assert "AttributeError" in error
    auth.request.assert_not_called()  # the SO write never started


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "args",
    [{"alert_id": "short"}, {"alert_id": "abcdefgh", "case_title": None, "case_description": "w"}],
)
async def test_a_write_that_the_tool_refuses_has_a_result_record(
    settings_kratos: Settings, args: dict[str, Any]
) -> None:
    """Panel of 1.6.2, F5 part c: the real tool refused the arguments, and the
    audit trail kept an intent with no result."""
    es = _ES(index_fails=False)
    auth = AsyncMock()
    tool = "escalate_to_case" if "case_title" in args else "ack_alert"
    _result, error = await execute_write_tool(
        tool, args, auth=auth, settings=settings_kratos, audit=_audit(es, settings_kratos)
    )
    assert error is not None
    auth.request.assert_not_called()
    assert [d["payload"]["phase"] for d in es.indexed] == ["intent", "result"]
    result = es.indexed[1]["payload"]
    assert result["ok"] is False
    assert result["error"] == error
    # The cause can be an answer that soc-ai cannot decode, so the record
    # does not say that the write never left soc-ai.
    assert "sent" not in result
