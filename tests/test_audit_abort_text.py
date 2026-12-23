"""The text of a write that the audit trail stopped, and how callers classify it.

Hermetic walk of 2026-12-12, state C: "Acknowledge this alert only" on the
Investigation page showed the raw backend text "aborted: audit write failed;
mutating action aborted (fail-closed). Check the audit ES index/credential and
retry." It started lowercase, joined clauses with a semicolon, held an aside
and a slash term, and named mechanics that the analyst cannot act on.

The text now says what happened, that Security Onion did not change, and what
to check. The callers that must tell an audit stop from other failures read
the typed cause of :class:`~soc_ai.tools.write_exec.WriteError`, never the text.
"""

from __future__ import annotations

from typing import Any

import pytest
from soc_ai.audit.logger import AuditWriteError
from soc_ai.audit.write_health import FAILURE_SENTENCE
from soc_ai.config import Settings
from soc_ai.tools import write_exec

from tests.test_audit_monthly_index import _event, _FullGrid, _logger


class _StoppingAudit:
    """An audit logger whose mutating record fails with *failure*."""

    def __init__(self, failure: Any) -> None:
        self.failure = failure

    async def log_kind(self, *_a: Any, **kwargs: Any) -> None:
        if kwargs.get("mutating"):
            raise AuditWriteError(failure=self.failure)


async def _stopped(settings: Settings, failure: Any) -> str | None:
    _result, error = await write_exec.execute_write_tool(
        "ack_alert",
        {"alert_id": "a-1"},
        auth=object(),  # type: ignore[arg-type]
        settings=settings,
        audit=_StoppingAudit(failure),  # type: ignore[arg-type]
    )
    return error


async def test_a_stopped_write_says_what_happened_and_what_to_check(
    settings_kratos: Settings,
) -> None:
    error = await _stopped(settings_kratos, "shard_limit")
    assert error is not None
    assert error == (
        "soc-ai could not write the audit record of this action, so it stopped the "
        "action. Nothing changed in Security Onion. The grid had no free shard to "
        "create the audit index. Check the Audit trail row on the Status page. Then "
        "run soc-ai doctor on the soc-ai host."
    )
    for mechanic in ("aborted", "fail-closed", ";", "/", "(", "ES index"):
        assert mechanic not in error
    assert write_exec.systemic_failure(error) == write_exec.SYSTEMIC_AUDIT


@pytest.mark.parametrize("failure", sorted(FAILURE_SENTENCE))
async def test_each_failure_class_gives_its_own_sentence(
    settings_kratos: Settings, failure: str
) -> None:
    error = await _stopped(settings_kratos, failure)
    assert error is not None
    assert FAILURE_SENTENCE[failure] in error
    assert write_exec.systemic_failure(error) == write_exec.SYSTEMIC_AUDIT


async def test_the_logger_names_the_failure_class_on_the_error(
    settings_kratos: Settings,
) -> None:
    """A real refusal for the shard limit, with no index to fall back to."""
    audit, _clock = _logger(_FullGrid(free_shards=0), settings_kratos)
    with pytest.raises(AuditWriteError) as raised:
        await audit.log(_event(0), mutating=True)
    assert raised.value.failure == "shard_limit"
    assert str(raised.value) == FAILURE_SENTENCE["shard_limit"]


def test_a_finding_case_reads_the_cause_and_not_the_text() -> None:
    from soc_ai.api.webui.routes_actions import _no_case_was_opened

    stopped = write_exec.WriteError("Any text at all.", write_exec.SYSTEMIC_AUDIT)
    assert _no_case_was_opened(stopped) is True
    # The old prefix with no cause proves nothing: a text is no cause.
    assert _no_case_was_opened("aborted: the old text") is False
    grid = write_exec.WriteError("aborted: a grid error", write_exec.SYSTEMIC_GRID)
    assert _no_case_was_opened(grid) is False


def test_a_campaign_case_names_the_audit_stop_by_the_cause() -> None:
    from soc_ai.api.webui.routes_campaign_case import refusal_reason

    stopped = write_exec.WriteError("Any text at all.", write_exec.SYSTEMIC_AUDIT)
    assert refusal_reason(stopped) == (
        "soc-ai could not write the audit record of the write, so it made no call."
    )
    assert "audit record" not in refusal_reason("aborted: the old text")
