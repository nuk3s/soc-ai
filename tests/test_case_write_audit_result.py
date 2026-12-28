"""The audit record of a case write states the true result.

Audit of the held stack, 2026-12-22, sem-writes-3 and walk-held-flows-5. The
record of an escalate said ``ok: true`` and the case id when Security Onion
refused the attach, so the audit trail disagreed with the error on the card.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from soc_ai.config import Settings
from soc_ai.tools.write_exec import (
    ATTACH_TOOL,
    CAMPAIGN_CASE_TOOL,
    FINDING_CASE_TOOL,
    GROUP_CASE_TOOL,
    execute_write_tool,
)

from tests.test_escalate_case_kept import _ALERT, _Audit

_CREATE, _ATTACH, _MARK = "/api/case/", "/api/case/events", "/api/events/ack"


async def _record(settings: Settings, tool: str, faults: dict[str, Any]) -> dict[str, Any]:
    class _So:
        async def request(self, _method: str, url: str, **_kw: Any) -> httpx.Response:
            fault = faults.get(url)
            if isinstance(fault, Exception):
                raise fault
            if isinstance(fault, httpx.Response):
                return fault
            body = {_CREATE: {"id": "case-1"}, _ATTACH: {"count": 1}, _MARK: {}}[url]
            return httpx.Response(200, json=body)

    ids = {"alert_id": _ALERT} if tool == "escalate_to_case" else {"alert_ids": [_ALERT]}
    audit = _Audit()
    await execute_write_tool(
        tool,
        {"case_title": "t", "case_description": "d", "case_id": "case-1", **ids},
        auth=_So(),  # type: ignore[arg-type]
        settings=settings,
        audit=audit,  # type: ignore[arg-type]
    )
    (record,) = audit.results()
    return record


@pytest.mark.parametrize(
    ("faults", "facts"),
    [
        ({_ATTACH: httpx.Response(403, text="x")}, {"case_id": "case-1"}),
        ({_ATTACH: httpx.Response(200, json={"count": 0})}, {"case_id": "case-1"}),
        ({_ATTACH: httpx.ReadTimeout("x")}, {"case_id": "case-1", "attach_unknown": True}),
        ({_CREATE: httpx.Response(200, text="")}, {"create_unknown": True}),
    ],
    ids=["refused", "empty", "no-answer", "no-case-id"],
)
async def test_an_escalate_with_the_alert_on_no_confirmed_case_is_not_ok(
    settings_kratos: Settings, faults: dict[str, Any], facts: dict[str, Any]
) -> None:
    record = await _record(settings_kratos, "escalate_to_case", faults)
    assert record["ok"] is False
    assert record["alert_linked"] is False
    assert record["link_error"]
    assert facts.items() <= record.items()


async def test_control_an_escalate_whose_alert_is_on_the_case_is_ok(
    settings_kratos: Settings,
) -> None:
    record = await _record(settings_kratos, "escalate_to_case", {})
    assert (record["ok"], record["alert_linked"], record["marked_escalated"]) == (True, True, True)
    assert "link_error" not in record

    # Only the mark failed. The alert is on the case, and the record says both.
    record = await _record(
        settings_kratos, "escalate_to_case", {_MARK: httpx.Response(500, text="x")}
    )
    assert (record["ok"], record["alert_linked"], record["marked_escalated"]) == (True, True, False)
    assert record["mark_error"]
    assert record["raw_answer"] == "the mark returned 500: x"


async def test_the_raw_answer_of_a_refused_attach_goes_to_the_audit_record_and_the_log(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    """walk-held-flows-13. The card showed the JSON body of Security Onion."""
    from soc_ai.api.webui.routes_actions import _escalate_outcome

    refused = httpx.Response(400, json={"error": "mock"})
    record = await _record(settings_kratos, "escalate_to_case", {_ATTACH: refused})
    assert record["raw_answer"].startswith("the attach returned 400: {")
    assert record["raw_answer"] in caplog.text
    linked, sentence = _escalate_outcome(record)
    assert linked is False
    assert sentence == (
        "Security Onion opened the case case-1 and refused the attach of the alert. "
        "soc-ai recorded no escalation. Close or reuse case case-1."
    )


@pytest.mark.parametrize("tool", [FINDING_CASE_TOOL, CAMPAIGN_CASE_TOOL])
async def test_the_case_of_a_finding_or_a_campaign_names_the_alerts_it_does_not_hold(
    settings_kratos: Settings, tool: str
) -> None:
    record = await _record(settings_kratos, tool, {_ATTACH: httpx.Response(504, text="x")})
    # The case is the subject, so a case with no alert is a result.
    assert (record["ok"], record["case_id"]) == (True, "case-1")
    assert record["alerts_attached"] == []
    assert list(record["alerts_unattached"]) == [_ALERT]
    assert record["alerts_attach_unknown"] == [_ALERT]


@pytest.mark.parametrize("tool", [GROUP_CASE_TOOL, ATTACH_TOOL])
async def test_a_write_of_a_group_with_no_alert_on_the_case_is_not_ok(
    settings_kratos: Settings, tool: str
) -> None:
    """The alerts are the subject, as they are in the escalate of one alert."""
    for fault in (httpx.ReadTimeout("x"), httpx.Response(200, json={"count": 0})):
        record = await _record(settings_kratos, tool, {_ATTACH: fault})
        assert (record["ok"], record["alerts_attached"]) == (False, [])
        assert list(record["alerts_unattached"]) == [_ALERT]
    # The control: the alert is on the case.
    record = await _record(settings_kratos, tool, {})
    assert (record["ok"], record["alerts_attached"]) == (True, [_ALERT])
