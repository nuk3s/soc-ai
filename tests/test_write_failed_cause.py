"""The answer of a group write names the cause of its failed writes.

The walk of 2026-12-12 pressed Acknowledge on the Alerts page while the audit
trail refused each write. The route answered ``{acked: 0, failed: 5}``, and the
console could not say why: the answer held no cause. ``failed_cause`` carries
the cause that :func:`soc_ai.tools.write_exec.systemic_failure` reads from
each failed write: ``audit`` or ``grid``. It is null when no write failed, and
when each failure belongs to its own alert. The console turns the code into
plain words, so the route sends no sentence of its own.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.tools.write_exec import SYSTEMIC_AUDIT, SYSTEMIC_GRID, WriteError
from soc_ai.webui.alerts_query import AlertEvent

_RULE = "ET POLICY curl User-Agent Outbound"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as c:
            yield c


def _event(idx: int) -> AlertEvent:
    return AlertEvent(
        es_id=f"ev-{idx}",
        timestamp="2026-12-12T22:00:00Z",
        src="192.0.2.1",
        dst="192.0.2.2",
        severity="low",
        host="wks-1",
    )


def _writer(errors: dict[str, str | None]) -> Any:
    """A write path that answers each alert id with the error in ``errors``."""

    async def fake_write(
        _tool: str, tool_args: dict[str, Any], **_kwargs: Any
    ) -> tuple[dict[str, Any] | None, str | None]:
        error = errors.get(tool_args.get("alert_id") or tool_args["alert_ids"][0])
        return (None, error) if error is not None else ({"ok": True, "alert_linked": True}, None)

    return fake_write


def _group_post(client: TestClient, path: str, errors: dict[str, str | None]) -> dict[str, Any]:
    events = [_event(i) for i in range(len(errors))]

    async def fake_fetch(*_args: Any, **kwargs: Any) -> list[AlertEvent]:
        return [] if int(kwargs.get("offset", 0)) else events

    with (
        patch("soc_ai.api.webui_api.aq.fetch_group_events", fake_fetch),
        patch("soc_ai.api.webui_api.aq.count_group_events", AsyncMock(return_value=len(events))),
        # The acknowledge writes through bulk_writes.ack_bounded, and the
        # escalate through the route module.
        patch("soc_ai.tools.write_exec.execute_write_tool", _writer(errors)),
        patch("soc_ai.api.webui.routes_alert_actions.execute_write_tool", _writer(errors)),
        patch(
            "soc_ai.api.webui.routes_alert_actions._existing_case_links",
            AsyncMock(return_value={}),
        ),
    ):
        resp = client.post(path, json={"rule_name": _RULE, "range": "24h"})
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def _audit() -> WriteError:
    return WriteError("aborted: the audit write failed", SYSTEMIC_AUDIT)


def _grid() -> WriteError:
    return WriteError("SOC answered 502", SYSTEMIC_GRID)


def test_an_ack_that_the_audit_trail_stops_names_the_audit_cause(client: TestClient) -> None:
    body = _group_post(client, "/api/v1/alerts/ack-group", {f"ev-{i}": _audit() for i in range(5)})
    assert (body["acked"], body["failed"]) == (0, 5)
    assert body["failed_cause"] == "audit"


def test_an_ack_that_security_onion_refuses_names_the_grid_cause(client: TestClient) -> None:
    errors: dict[str, str | None] = {"ev-0": None, "ev-1": _grid(), "ev-2": _grid()}
    body = _group_post(client, "/api/v1/alerts/ack-group", errors)
    assert (body["acked"], body["failed"]) == (1, 2)
    assert body["failed_cause"] == "grid"


def test_the_cause_is_the_failure_that_stopped_the_acknowledge(client: TestClient) -> None:
    """The fan-out (bulk_writes.ack_bounded) stops at the first failure that
    each next write meets too. The answer names that cause, and each later
    alert gets no write: it counts in ``failed`` and in ``held_back``."""
    errors: dict[str, str | None] = {"ev-0": _grid(), "ev-1": _audit()}
    body = _group_post(client, "/api/v1/alerts/ack-group", errors)
    assert body["failed_cause"] == "grid"
    assert (body["acked"], body["failed"], body["held_back"]) == (0, 2, 1)
    errors = {"ev-0": _audit(), "ev-1": _grid()}
    body = _group_post(client, "/api/v1/alerts/ack-group", errors)
    assert body["failed_cause"] == "audit"
    assert (body["acked"], body["failed"], body["held_back"]) == (0, 2, 1)


def test_a_failure_of_one_alert_names_no_shared_cause(client: TestClient) -> None:
    errors: dict[str, str | None] = {"ev-0": "SOC answered 404", "ev-1": None}
    body = _group_post(client, "/api/v1/alerts/ack-group", errors)
    assert (body["acked"], body["failed"]) == (1, 1)
    assert body["failed_cause"] is None


def test_negative_control_a_clean_ack_names_no_cause(client: TestClient) -> None:
    body = _group_post(client, "/api/v1/alerts/ack-group", {"ev-0": None, "ev-1": None})
    assert (body["acked"], body["failed"]) == (2, 0)
    assert body["failed_cause"] is None


def test_an_escalate_that_the_audit_trail_stops_names_the_audit_cause(
    client: TestClient,
) -> None:
    body = _group_post(
        client, "/api/v1/alerts/escalate-group", {f"ev-{i}": _audit() for i in range(3)}
    )
    assert (body["escalated"], body["failed"]) == (0, 3)
    assert body["failed_cause"] == "audit"


def test_an_ack_of_events_names_the_cause(client: TestClient) -> None:
    errors: dict[str, str | None] = {"a-1": _audit(), "a-2": _audit()}
    with patch("soc_ai.tools.write_exec.execute_write_tool", _writer(errors)):
        resp = client.post("/api/v1/alerts/ack-events", json={"es_ids": ["a-1", "a-2"]})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert (body["acked"], body["failed"]) == (0, 2)
    assert body["failed_cause"] == "audit"


# The group acknowledge of the investigation page (POST .../actions/N/execute).


def _ack_tool(error: Exception | None) -> Any:
    from soc_ai.tools._registry import ToolSpec

    async def fn(alert_id: str, *, auth: Any, settings: Any = None) -> dict[str, Any]:
        if error is not None:
            raise error
        return {"ok": True}

    return ToolSpec(name="ack_alert", read_only=False, description="", func=fn)


async def _seed(client: TestClient) -> str:
    from soc_ai.store import investigations as inv_svc

    async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
        inv = await inv_svc.create(db, alert_es_id="own", started_by="tester", rule_name="R")
        inv.report = {"recommended_actions": [{"tool_name": "ack_alert", "rationale": "x"}]}
        inv.verdict = "false_positive"
        inv.status = "complete"
        await db.commit()
        return str(inv.id)


def _execute(client: TestClient, error: Exception | None) -> dict[str, Any]:
    inv_id = asyncio.run(_seed(client))
    group = [_event(1), _event(2)]
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=group)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_ack_tool(error)),
    ):
        resp = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def test_a_group_ack_of_the_investigation_page_names_the_grid_cause(client: TestClient) -> None:
    from soc_ai.errors import SoApiError

    body = _execute(client, SoApiError("SOC answered 503", status_code=503))
    assert body["status"] == "error"
    assert body["failed_cause"] == "grid"


def test_negative_control_a_clean_group_ack_names_no_cause(client: TestClient) -> None:
    body = _execute(client, None)
    assert body["status"] == "executed"
    assert body["failed_cause"] is None


# Review 2026-12-12, round 3: the error of a group acknowledge with a failed
# write said "Acknowledged 0 of 5 alerts of this rule from the last 7 days. 5
# failed." The Alerts page states the same fact as "soc-ai acknowledged no
# alert of X. The acknowledge of 5 alerts failed." The first word of the
# server text was the done word, and "5 failed." was a fragment.


def _ack_tool_failing_for(ids: set[str], error: Exception) -> Any:
    from soc_ai.tools._registry import ToolSpec

    async def fn(alert_id: str, *, auth: Any, settings: Any = None) -> dict[str, Any]:
        if alert_id in ids:
            raise error
        return {"ok": True}

    return ToolSpec(name="ack_alert", read_only=False, description="", func=fn)


def _execute_with(client: TestClient, tool: Any) -> dict[str, Any]:
    inv_id = asyncio.run(_seed(client))
    group = [_event(1), _event(2)]
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=group)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=tool),
    ):
        resp = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def test_a_group_ack_where_each_write_failed_states_the_words_of_the_console(
    client: TestClient,
) -> None:
    from soc_ai.errors import SoApiError

    body = _execute(client, SoApiError("SOC answered 503", status_code=503))
    assert body["status"] == "error"
    assert (body["count"], body["failed"]) == (0, 3)
    assert body["error"] == (
        "soc-ai acknowledged no alert of this rule from the last 7 days. The acknowledge of "
        "3 alerts failed."
    )


def test_a_group_ack_where_some_writes_failed_states_the_counts_of_the_console(
    client: TestClient,
) -> None:
    from soc_ai.errors import SoApiError

    tool = _ack_tool_failing_for({"ev-1"}, SoApiError("SOC answered 404", status_code=404))
    body = _execute_with(client, tool)
    assert body["status"] == "executed"
    # The count of the failed writes, for the guard of the Alerts list. The
    # failure of one alert names no shared cause (review 2026-12-12, round 3).
    assert (body["count"], body["failed"], body["failed_cause"]) == (2, 1, None)
    detail = str(body["detail"])
    assert detail.startswith("soc-ai acknowledged "), detail
    assert " of this rule from the last 7 days. The acknowledge of 1 alert failed." in detail


def test_negative_control_a_clean_group_ack_keeps_the_done_sentence(client: TestClient) -> None:
    body = _execute(client, None)
    assert str(body["detail"]).startswith("Acknowledged ")
    assert body["failed"] == 0


# Review 2026-12-12, round 3, state G: "Acknowledge this alert only" showed
# the raw answer `ack_alert returned 500: {"error": "ERROR_ACK_FAILED"}`. The
# text named a tool, an HTTP code and a JSON body. The group choice on the
# same card said "Security Onion did not accept the acknowledge."


def _execute_only(client: TestClient, error: Exception) -> dict[str, Any]:
    inv_id = asyncio.run(_seed(client))
    with (
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_ack_tool(error)),
    ):
        resp = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": "alert"}
        )
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def test_a_refused_acknowledge_of_one_alert_states_the_words_of_the_group_path(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    from soc_ai.errors import SoApiError
    from soc_ai.tools.write_exec import GRID_CHECK

    raw = 'ack_alert returned 500: {"error": "ERROR_ACK_FAILED"}'
    with caplog.at_level(logging.WARNING, logger="soc_ai.tools.write_exec"):
        body = _execute_only(client, SoApiError(raw, status_code=500))
    assert body["status"] == "error"
    assert body["error"] == f"Security Onion did not accept the acknowledge. {GRID_CHECK}"
    # The status code and the body stay in the log.
    assert any(raw in r.getMessage() for r in caplog.records)


def test_a_refusal_of_one_alert_gives_the_press_again_as_the_next_step(
    client: TestClient,
) -> None:
    from soc_ai.errors import SoApiError

    body = _execute_only(client, SoApiError("ack_alert returned 404: not found", status_code=404))
    # The row of Needs you has no Retry button, so the step names no button
    # (review 2026-12-12, round 4).
    assert (
        body["error"] == "Security Onion did not accept the acknowledge. Try the acknowledge again."
    )


# Review 2026-12-12, round 4: a write that Security Onion did not answer kept
# the raw text, for example "tool invocation failed: ConnectError: All
# connection attempts failed; dropped_args=[]". The group choice of the same
# card stated the fault in plain words. An unreachable Security Onion is the
# more usual fault on production.


def _login_with_no_answer() -> Exception:
    """The fault of a fresh session on an unreachable grid.

    The hermetic walk of round 4: the login of the client wraps the transport
    error in SoAuthError, and the write said "did not accept".
    """
    from soc_ai.errors import SoAuthError

    error = SoAuthError("Kratos login flow init failed: All connection attempts failed")
    error.__cause__ = httpx.ConnectError("All connection attempts failed")
    return error


@pytest.mark.parametrize(
    ("error", "raw"),
    [
        (httpx.ConnectError("All connection attempts failed"), "ConnectError"),
        (httpx.ReadTimeout("timed out"), "ReadTimeout"),
        (_login_with_no_answer(), "Kratos login flow init failed"),
    ],
    ids=["connect", "timeout", "login"],
)
def test_an_acknowledge_that_security_onion_does_not_answer_states_a_plain_sentence(
    client: TestClient, caplog: pytest.LogCaptureFixture, error: Exception, raw: str
) -> None:
    import logging

    from soc_ai.tools.write_exec import GRID_CHECK

    with caplog.at_level(logging.WARNING, logger="soc_ai.tools.write_exec"):
        body = _execute_only(client, error)
    assert body["status"] == "error"
    # Round 2 dogfood, R2-BAR-10: the bulk press states "Security Onion did
    # not answer." for the same write, so the card states it too.
    assert body["error"] == f"Security Onion did not answer the acknowledge. {GRID_CHECK}"
    assert raw not in body["error"]
    assert "dropped_args" not in body["error"]
    # The raw text stays in the log, at WARNING.
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert any(raw in r.getMessage() for r in warnings)


def test_negative_control_a_login_that_security_onion_refused_states_did_not_accept(
    client: TestClient,
) -> None:
    """A login that Security Onion answered with an error got an answer."""
    from soc_ai.errors import SoAuthError
    from soc_ai.tools.write_exec import GRID_CHECK

    body = _execute_only(client, SoAuthError("Kratos rejected credentials (HTTP 400)"))
    assert body["error"] == f"Security Onion did not accept the acknowledge. {GRID_CHECK}"


async def test_the_error_of_a_write_with_no_answer_keeps_the_raw_text(
    settings_kratos: Settings,
) -> None:
    """The text of the error stays raw for the log and the audit record. Only
    refused_text gives the analyst the sentence."""
    from soc_ai.tools.write_exec import execute_write_tool

    audit = AsyncMock()
    tool = _ack_tool(httpx.ConnectError("All connection attempts failed"))
    with patch("soc_ai.tools.write_exec.get_tool", return_value=tool):
        result, error = await execute_write_tool(
            "ack_alert",
            {"alert_id": "abcdefgh"},
            auth=AsyncMock(),
            settings=settings_kratos,
            audit=audit,
        )
    assert result is None
    assert isinstance(error, WriteError)
    assert (error.cause, error.refused) == (SYSTEMIC_GRID, True)
    assert "ConnectError: All connection attempts failed" in error
    results = [c.args[2] for c in audit.log_kind.call_args_list if c.args[1] == "tool_result"]
    assert len(results) == 1
    assert results[0]["ok"] is False
    assert "ConnectError: All connection attempts failed" in results[0]["error"]


def test_negative_control_a_defect_of_soc_ai_keeps_its_text(client: TestClient) -> None:
    """A fault of soc-ai is no fault of Security Onion. The text names no
    Security Onion, and it keeps the raw text."""
    body = _execute_only(client, AttributeError("'NoneType' object has no attribute 'strip'"))
    assert body["status"] == "error"
    assert "Security Onion" not in body["error"]
    assert "AttributeError" in body["error"]


# Review 2026-12-12, round 4: the case of a promoted hunt finding answered
# with the raw text "open_finding_case returned 500: ...". The stored detail
# keeps the raw text, because the doctor and the check of a refused create
# read it.


def _open_intent(title: str) -> str:
    return (
        "An earlier press started a Security Onion case for this finding, and soc-ai has "
        "no record of the result. A case can exist. soc-ai opens no case. Look in the "
        f'Cases page of Security Onion for the title "{title}".'
    )


def _failed_receipts(client: TestClient, run_id: str) -> list[dict[str, Any]]:
    from soc_ai.store.models import InvestigationEvent
    from sqlalchemy import select

    async def read() -> list[dict[str, Any]]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            rows = await db.scalars(
                select(InvestigationEvent.payload).where(
                    InvestigationEvent.investigation_id == run_id,
                    InvestigationEvent.kind == "action_executed",
                )
            )
            return [dict(p) for p in rows if p.get("phase") == "failed"]

    return asyncio.run(read())


def test_a_finding_case_that_security_onion_refused_states_a_plain_sentence(
    client: TestClient,
) -> None:
    from tests.test_finding_case import _execute as _case_press
    from tests.test_finding_case import _SecurityOnion, _setup

    _setup(client)
    res, _grid = _case_press(client, "INV-FINDING", _SecurityOnion(create_status=400))
    body = res.json()
    assert body["status"] == "error", body
    assert body["error"] == "Security Onion did not open the case. Try to open the case again."
    assert "returned 400" not in body["error"]
    # The stored detail keeps the raw answer.
    [failed] = _failed_receipts(client, "INV-FINDING")
    assert failed["detail"].startswith("open_finding_case returned 400:")
    # A 4xx proves that no case exists, so the next press opens the case.
    again, grid = _case_press(client, "INV-FINDING")
    assert again.json()["status"] == "executed", again.text
    assert len(grid.created) == 1


def test_a_finding_case_with_a_server_error_states_a_plain_sentence(client: TestClient) -> None:
    from soc_ai.tools.write_exec import GRID_CHECK

    from tests.test_finding_case import _TITLE, _SecurityOnion, _setup
    from tests.test_finding_case import _execute as _case_press

    _setup(client)
    res, _grid = _case_press(client, "INV-FINDING", _SecurityOnion(create_status=500))
    body = res.json()
    assert body["status"] == "error", body
    # A 5xx can follow a create that took effect, so the sentence claims no
    # refusal: "did not open the case" stood before "A case can exist."
    assert body["error"] == (
        f"Security Onion did not confirm that it opened the case. {GRID_CHECK} "
        f"{_open_intent(_TITLE)}"
    )
    # A 5xx can follow a create that took effect, so the intent stays open.
    again, grid = _case_press(client, "INV-FINDING")
    assert again.json()["status"] == "error"
    assert grid.created == []


def test_a_finding_case_that_security_onion_does_not_answer_states_a_plain_sentence(
    client: TestClient,
) -> None:
    from soc_ai.tools.write_exec import GRID_CHECK

    from tests.test_finding_case import _TITLE, _SecurityOnion, _setup
    from tests.test_finding_case import _execute as _case_press

    class _NoAnswer(_SecurityOnion):
        async def request(self, method: str, url: str, **kwargs: Any) -> Any:
            if url == "/api/case/":
                raise httpx.ConnectError("All connection attempts failed")
            return await super().request(method, url, **kwargs)

    _setup(client)
    res, _grid = _case_press(client, "INV-FINDING", _NoAnswer())
    body = res.json()
    assert body["status"] == "error", body
    assert body["error"] == (
        f"Security Onion did not confirm that it opened the case. {GRID_CHECK} "
        f"{_open_intent(_TITLE)}"
    )
    assert "ConnectError" not in body["error"]


# Review 2026-12-12, round 4: "Security Onion did not accept the case." and
# "Try the case again." are weak English, because a case is a thing and not
# an action. The two case writes state the case. The acknowledge, the
# escalation and the comment keep their form.


@pytest.mark.parametrize("tool", ["open_finding_case", "open_campaign_case"])
def test_a_refused_case_states_that_security_onion_did_not_open_it(tool: str) -> None:
    from soc_ai.tools.write_exec import GRID_CHECK, SYSTEMIC_GRID, WriteError, refused_text

    refused = WriteError(f"{tool} returned 400: {{'error': 'x'}}", refused=True)
    assert refused_text(tool, refused) == (
        "Security Onion did not open the case. Try to open the case again."
    )
    # A 401 proves no case too, and the next write meets it as well.
    login = WriteError(f"{tool} returned 401: denied", SYSTEMIC_GRID, refused=True)
    assert refused_text(tool, login) == f"Security Onion did not open the case. {GRID_CHECK}"


@pytest.mark.parametrize("tool", ["open_finding_case", "open_campaign_case"])
def test_a_case_with_an_unknown_outcome_claims_no_refusal(tool: str) -> None:
    from soc_ai.tools.write_exec import GRID_CHECK, SYSTEMIC_GRID, WriteError, refused_text

    server = WriteError(f"{tool} returned 503: busy", SYSTEMIC_GRID, refused=True)
    silent = WriteError(
        "tool invocation failed: ConnectError: x", SYSTEMIC_GRID, refused=True, answered=False
    )
    for error in (server, silent):
        assert refused_text(tool, error) == (
            f"Security Onion did not confirm that it opened the case. {GRID_CHECK}"
        )


@pytest.mark.parametrize(
    ("tool", "word"),
    [
        ("ack_alert", "acknowledge"),
        ("escalate_to_case", "escalation"),
        ("add_case_comment", "comment"),
    ],
)
def test_negative_control_the_other_writes_keep_their_form(tool: str, word: str) -> None:
    from soc_ai.tools.write_exec import GRID_CHECK, SYSTEMIC_GRID, WriteError, refused_text

    refused = WriteError(f"{tool} returned 400: x", refused=True)
    assert refused_text(tool, refused) == (
        f"Security Onion did not accept the {word}. Try the {word} again."
    )
    grid = WriteError(f"{tool} returned 503: x", SYSTEMIC_GRID, refused=True)
    assert refused_text(tool, grid) == f"Security Onion did not accept the {word}. {GRID_CHECK}"


# Walk 2026-12-13, B2: Security Onion answered 403 to each case create of a
# group escalate. The answer named no cause, so the toast said "Press Escalate
# to try again." A 403 repeats on each press. It refuses the role or the
# session of the soc-ai account, so each next write meets it too, as a 401
# does. A 400, a 404, a 409 and a 422 still belong to one alert.


@pytest.mark.parametrize("status", [401, 403, 429, 500, 503])
def test_an_answer_that_each_next_write_meets_is_the_grid_cause(status: int) -> None:
    from soc_ai.errors import SoApiError
    from soc_ai.tools.write_exec import _grid_cause

    assert _grid_cause(SoApiError(f"returned {status}", status_code=status)) == SYSTEMIC_GRID


@pytest.mark.parametrize("status", [400, 404, 409, 422])
def test_negative_control_an_answer_for_one_alert_has_no_shared_cause(status: int) -> None:
    from soc_ai.errors import SoApiError
    from soc_ai.tools.write_exec import _grid_cause

    assert _grid_cause(SoApiError(f"returned {status}", status_code=status)) is None


def test_an_escalate_that_security_onion_forbids_names_the_grid_cause(client: TestClient) -> None:
    from soc_ai.errors import SoApiError
    from soc_ai.tools.write_exec import GRID_CHECK, refused_text

    from tests.test_grid_write_record import _ack_tool

    events = [_event(i) for i in range(3)]

    async def fake_fetch(*_args: Any, **kwargs: Any) -> list[AlertEvent]:
        return [] if int(kwargs.get("offset", 0)) else events

    forbidden = SoApiError("escalate_to_case returned 403: forbidden", status_code=403)
    with (
        patch("soc_ai.api.webui_api.aq.fetch_group_events", fake_fetch),
        patch("soc_ai.api.webui_api.aq.count_group_events", AsyncMock(return_value=3)),
        patch(
            "soc_ai.api.webui.routes_alert_actions._existing_case_links",
            AsyncMock(return_value={}),
        ),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_ack_tool(forbidden)),
    ):
        resp = client.post(
            "/api/v1/alerts/escalate-group", json={"rule_name": _RULE, "range": "24h"}
        )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert (body["escalated"], body["failed"], body["failed_cause"]) == (0, 3, "grid")
    # The card of one write states the same cause and the same step.
    one = WriteError("escalate_to_case returned 403: forbidden", SYSTEMIC_GRID, refused=True)
    assert refused_text("escalate_to_case", one) == (
        f"Security Onion did not accept the escalation. {GRID_CHECK}"
    )


# Round 2 dogfood, bar R2-BAR-10: with no grid, the Acknowledge buttons of a
# Needs you row said "did not accept the acknowledge" while the bulk press said
# "Security Onion did not answer." Security Onion gave no answer, so each
# surface states that it did not answer.


@pytest.mark.parametrize(
    ("tool", "word"),
    [
        ("ack_alert", "acknowledge"),
        ("escalate_to_case", "escalation"),
        ("add_case_comment", "comment"),
    ],
)
def test_a_write_with_no_answer_states_that_security_onion_did_not_answer(
    tool: str, word: str
) -> None:
    from soc_ai.tools.write_exec import GRID_CHECK, SYSTEMIC_GRID, WriteError, refused_text

    silent = WriteError(
        f"tool invocation failed: ConnectError: {tool}", SYSTEMIC_GRID, refused=True, answered=False
    )
    text = refused_text(tool, silent)
    assert text == f"Security Onion did not answer the {word}. {GRID_CHECK}"
    assert "did not accept" not in text


# Recheck of round 2, RC-CON-05: the answer of a group acknowledge named the
# cause "grid" for a write that Security Onion refused and for a write with no
# answer. The console read "grid" as "Security Onion did not accept the
# acknowledge." beside a press with no answer, while "Acknowledge this alert"
# on the same grid stated "Security Onion did not answer the acknowledge."
# ``failed_no_answer`` tells the console that the write that stopped the press
# got no answer.


def _silent() -> WriteError:
    return WriteError(
        "tool invocation failed: ConnectError: no route to host",
        SYSTEMIC_GRID,
        refused=True,
        answered=False,
    )


@pytest.fixture
def _no_reread_pause() -> Iterator[None]:
    from soc_ai.webui import bulk_writes

    with patch.object(bulk_writes, "REREAD_PAUSE_S", 0.0):
        yield


@pytest.mark.usefixtures("_no_reread_pause")
def test_an_ack_with_no_answer_states_that_the_write_got_no_answer(client: TestClient) -> None:
    errors: dict[str, str | None] = {f"ev-{i}": _silent() for i in range(5)}
    body = _group_post(client, "/api/v1/alerts/ack-group", errors)
    assert (body["acked"], body["failed"], body["held_back"]) == (0, 5, 4)
    assert body["failed_cause"] == "grid"
    assert body["failed_no_answer"] is True


def test_negative_control_an_ack_that_security_onion_refused_got_an_answer(
    client: TestClient,
) -> None:
    errors: dict[str, str | None] = {f"ev-{i}": _grid() for i in range(3)}
    body = _group_post(client, "/api/v1/alerts/ack-group", errors)
    assert body["failed_cause"] == "grid"
    assert body["failed_no_answer"] is False


@pytest.mark.usefixtures("_no_reread_pause")
def test_an_ack_of_events_with_no_answer_states_that_the_write_got_no_answer(
    client: TestClient,
) -> None:
    errors: dict[str, str | None] = {"a-1": _silent(), "a-2": _silent()}
    with patch("soc_ai.tools.write_exec.execute_write_tool", _writer(errors)):
        resp = client.post("/api/v1/alerts/ack-events", json={"es_ids": ["a-1", "a-2"]})
    assert resp.status_code == 200, resp.text
    assert resp.json()["failed_no_answer"] is True


@pytest.mark.usefixtures("_no_reread_pause")
def test_a_group_ack_of_the_investigation_page_with_no_answer_states_it(
    client: TestClient,
) -> None:
    body = _execute(client, httpx.ConnectError("no route to host"))
    assert body["status"] == "error"
    assert body["failed_cause"] == "grid"
    assert body["failed_no_answer"] is True


def test_negative_control_a_refused_group_ack_of_the_investigation_page_got_an_answer(
    client: TestClient,
) -> None:
    from soc_ai.errors import SoApiError

    body = _execute(client, SoApiError("SOC answered 503", status_code=503))
    assert body["failed_cause"] == "grid"
    assert body["failed_no_answer"] is False
