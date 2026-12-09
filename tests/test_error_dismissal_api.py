"""The actor of the Dismiss of a failed investigation, and its audit records (owner, 2026-11-24).

``POST /investigations/{id}/dismiss-error`` stores the caller beside the time,
and ``POST .../dismiss-error/undo`` clears both. The two routes answer the
state after the press: ``errorDismissed``, ``errorDismissedAt`` and
``errorDismissedBy``. The detail and the list row carry the same two fields.

Each write gets an audit record: ``error_dismissed`` and
``error_dismissed_undone``. The Dismiss and the Undo change no decision of the
analyst on a threat and nothing in Security Onion. The store write comes
first, and the audit record follows it. A failed audit write is logged and
does not fail the press.

The data is synthetic: placeholder token names and rule names.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Iterator
from datetime import datetime
from typing import Any, get_args
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.audit.logger import AuditWriteError
from soc_ai.audit.schemas import AuditKind
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import auth as auth_svc
from soc_ai.store.models import Investigation

from tests.test_webui_api import _FALLBACK_REPORT, _seed_failed_run, _seed_finalized_run

ISO_UTC = r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?\+00:00$"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            app.state.audit = AsyncMock()
            yield test_client


def _do(client: TestClient, work: Any) -> Any:
    async def run() -> Any:
        async with client.app.state.db_sessionmaker() as db:
            return await work(db)

    return asyncio.run(run())


def _tokens(client: TestClient, *names: str) -> dict[str, dict[str, str]]:
    """One API token for each name. The caller is then ``token:<name>``."""

    async def work(db: Any) -> dict[str, dict[str, str]]:
        user = await auth_svc.create_user(db, "svc", "pw")
        out = {}
        for name in names:
            raw = await auth_svc.create_api_token(db, name, user.id)
            out[name] = {"Authorization": f"Bearer {raw}"}
        return out

    got: dict[str, dict[str, str]] = _do(client, work)
    return got


def _dismiss(client: TestClient, inv_id: str, headers: dict[str, str] | None = None) -> Any:
    return client.post(f"/api/v1/investigations/{inv_id}/dismiss-error", headers=headers or {})


def _undo(client: TestClient, inv_id: str, headers: dict[str, str] | None = None) -> Any:
    return client.post(f"/api/v1/investigations/{inv_id}/dismiss-error/undo", headers=headers or {})


def _stored(client: TestClient, inv_id: str) -> tuple[datetime | None, str | None]:
    async def work(db: Any) -> tuple[datetime | None, str | None]:
        row = await db.get(Investigation, inv_id)
        assert row is not None
        return row.error_dismissed_at, row.error_dismissed_by

    got: tuple[datetime | None, str | None] = _do(client, work)
    return got


def _fields(body: dict[str, Any]) -> tuple[Any, Any, Any]:
    return body["errorDismissed"], body["errorDismissedAt"], body["errorDismissedBy"]


def _detail(client: TestClient, inv_id: str) -> tuple[Any, Any, Any]:
    res = client.get(f"/api/v1/investigations/{inv_id}")
    assert res.status_code == 200, res.text
    return _fields(res.json())


def _list_row(client: TestClient, inv_id: str) -> tuple[Any, Any, Any]:
    rows = client.get("/api/v1/investigations?verdict=pipeline_error").json()["rows"]
    row = {r["id"]: r for r in rows}[inv_id]
    return _fields(row)


def _audits(client: TestClient) -> list[Any]:
    return list(client.app.state.audit.log_kind.await_args_list)


def _audit_kinds(client: TestClient) -> list[str]:
    return [c.args[1] for c in _audits(client)]


def test_the_two_audit_kinds_are_declared() -> None:
    """A kind outside AuditKind raises inside the audit writer, and the record is lost."""
    kinds = set(get_args(AuditKind))
    assert {"error_dismissed", "error_dismissed_undone"} <= kinds


def test_the_dismiss_stores_the_caller_and_every_surface_states_it(client: TestClient) -> None:
    headers = _tokens(client, "casey")["casey"]
    inv_id = _seed_failed_run(client, alert_es_id="ev-a1", rule_name="ET EXAMPLE ONE")
    assert _detail(client, inv_id) == (False, None, None)
    assert _list_row(client, inv_id) == (False, None, None)

    res = _dismiss(client, inv_id, headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert set(body) == {"ok", "errorDismissed", "errorDismissedAt", "errorDismissedBy"}
    assert body["ok"] is True
    dismissed, at, by = _fields(body)
    assert (dismissed, by) == (True, "token:casey")
    assert isinstance(at, str)
    assert re.match(ISO_UTC, at), at

    assert _detail(client, inv_id) == (True, at, "token:casey")
    assert _list_row(client, inv_id) == (True, at, "token:casey")
    stored_at, stored_by = _stored(client, inv_id)
    assert stored_by == "token:casey"
    assert stored_at is not None
    assert datetime.fromisoformat(at).replace(tzinfo=None) == stored_at


def test_an_anonymous_dismiss_stores_anonymous(client: TestClient) -> None:
    inv_id = _seed_finalized_run(client, _FALLBACK_REPORT)
    res = _dismiss(client, inv_id)
    assert res.status_code == 200, res.text
    assert res.json()["errorDismissedBy"] == "anonymous"
    assert _detail(client, inv_id)[2] == "anonymous"


def test_a_repeat_dismiss_keeps_the_first_actor_and_writes_no_record(client: TestClient) -> None:
    tokens = _tokens(client, "casey", "drew")
    inv_id = _seed_failed_run(client, alert_es_id="ev-a2", rule_name="ET EXAMPLE TWO")
    first = _dismiss(client, inv_id, tokens["casey"]).json()
    assert _audit_kinds(client) == ["error_dismissed"]

    again = _dismiss(client, inv_id, tokens["drew"])
    assert again.status_code == 200, again.text
    # The answer states the dismissal that stands: the first time and actor.
    assert _fields(again.json()) == _fields(first)
    assert _detail(client, inv_id) == (True, first["errorDismissedAt"], "token:casey")
    # NEGATIVE CONTROL: the repeat changed nothing, so the trail gets no record.
    assert _audit_kinds(client) == ["error_dismissed"]


def test_an_undo_clears_both_and_a_new_dismiss_stores_the_new_actor(client: TestClient) -> None:
    tokens = _tokens(client, "casey", "drew")
    inv_id = _seed_failed_run(client, alert_es_id="ev-a3", rule_name="ET EXAMPLE THREE")
    first = _dismiss(client, inv_id, tokens["casey"]).json()

    res = _undo(client, inv_id, tokens["drew"])
    assert res.status_code == 200, res.text
    assert res.json() == {
        "ok": True,
        "errorDismissed": False,
        "errorDismissedAt": None,
        "errorDismissedBy": None,
    }
    assert _stored(client, inv_id) == (None, None)
    assert _detail(client, inv_id) == (False, None, None)
    assert _list_row(client, inv_id) == (False, None, None)

    second = _dismiss(client, inv_id, tokens["drew"]).json()
    assert second["errorDismissedBy"] == "token:drew"
    assert second["errorDismissedAt"] is not None
    assert _detail(client, inv_id) == (True, second["errorDismissedAt"], "token:drew")
    assert first["errorDismissedBy"] == "token:casey"
    assert _audit_kinds(client) == ["error_dismissed", "error_dismissed_undone", "error_dismissed"]


def test_each_write_gets_an_audit_record_after_the_store_write(client: TestClient) -> None:
    """The record names the actor, and the store holds the change when the record is written."""
    tokens = _tokens(client, "casey", "drew")
    inv_id = _seed_failed_run(client, alert_es_id="ev-a4", rule_name="ET EXAMPLE FOUR")
    seen: list[tuple[str, Any]] = []

    async def record(session_id: str, kind: str, payload: dict[str, Any], **kw: Any) -> None:
        async with client.app.state.db_sessionmaker() as db:
            row = await db.get(Investigation, inv_id)
            assert row is not None
            seen.append((kind, row.error_dismissed_by))

    client.app.state.audit.log_kind.side_effect = record
    at = _dismiss(client, inv_id, tokens["casey"]).json()["errorDismissedAt"]
    assert _undo(client, inv_id, tokens["drew"]).status_code == 200
    # The store write came first: the record of the Dismiss reads the actor,
    # and the record of the Undo reads the cleared row.
    assert seen == [("error_dismissed", "token:casey"), ("error_dismissed_undone", None)]

    dismissed, undone = _audits(client)
    assert dismissed.args[0] == undone.args[0] == "error-dismiss"
    assert dismissed.args[2] == {
        "investigation_id": inv_id,
        "status": "error",
        "verdict": None,
        "user": "token:casey",
        "dismissed_at": at,
    }
    assert dismissed.kwargs["user"] == "token:casey"
    assert undone.args[2] == {
        "investigation_id": inv_id,
        "status": "error",
        "verdict": None,
        "user": "token:drew",
        "dismissed_at": at,
        "dismissed_by": "token:casey",
    }
    assert undone.kwargs["user"] == "token:drew"
    # The records do not gate the write: neither is a mutating record.
    assert not dismissed.kwargs.get("mutating", False)
    assert not undone.kwargs.get("mutating", False)


@pytest.mark.parametrize("error", [AuditWriteError("the audit index is down"), RuntimeError("x")])
def test_a_failed_audit_write_does_not_fail_the_press(
    client: TestClient, caplog: pytest.LogCaptureFixture, error: Exception
) -> None:
    headers = _tokens(client, "casey")["casey"]
    inv_id = _seed_failed_run(client, alert_es_id="ev-a5", rule_name="ET EXAMPLE FIVE")
    client.app.state.audit.log_kind.side_effect = error
    with caplog.at_level(logging.WARNING, logger="soc_ai.api.webui.routes_investigations"):
        res = _dismiss(client, inv_id, headers)
    assert res.status_code == 200, res.text
    assert res.json()["errorDismissedBy"] == "token:casey"
    assert _stored(client, inv_id)[1] == "token:casey"
    assert any("The dismissal stands" in r.getMessage() for r in caplog.records)

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="soc_ai.api.webui.routes_investigations"):
        undo = _undo(client, inv_id, headers)
    assert undo.status_code == 200, undo.text
    assert _stored(client, inv_id) == (None, None)
    assert any("The Undo stands" in r.getMessage() for r in caplog.records)


def test_a_press_with_no_audit_writer_still_stores_the_change(client: TestClient) -> None:
    inv_id = _seed_failed_run(client, alert_es_id="ev-a6", rule_name="ET EXAMPLE SIX")
    client.app.state.audit = None
    assert _dismiss(client, inv_id).status_code == 200
    assert _stored(client, inv_id)[1] == "anonymous"
    assert _undo(client, inv_id).status_code == 200
    assert _stored(client, inv_id) == (None, None)


def test_a_refused_press_writes_no_record(client: TestClient) -> None:
    """NEGATIVE CONTROL: a verdict, an unknown id and an Undo with no dismissal write nothing."""
    verdict = _seed_finalized_run(client, {"verdict": "needs_more_info", "citations": ["ev-1"]})
    assert _dismiss(client, verdict).status_code == 409
    assert _undo(client, verdict).status_code == 409
    assert _dismiss(client, "NO-SUCH-RUN").status_code == 404
    assert _undo(client, "NO-SUCH-RUN").status_code == 404
    failed = _seed_failed_run(client, alert_es_id="ev-a7", rule_name="ET EXAMPLE SEVEN")
    res = _undo(client, failed)
    assert res.status_code == 200
    assert _fields(res.json()) == (False, None, None)
    assert _audit_kinds(client) == []
    assert _stored(client, verdict) == (None, None)


def test_an_old_row_states_its_time_and_no_actor(client: TestClient) -> None:
    """A row that was dismissed before migration 0077 has a time and no actor."""
    inv_id = _seed_failed_run(client, alert_es_id="ev-a8", rule_name="ET EXAMPLE EIGHT")
    stamp = datetime(2026, 11, 20, 9, 41, 7)

    async def work(db: Any) -> None:
        row = await db.get(Investigation, inv_id)
        assert row is not None
        row.error_dismissed_at = stamp
        row.error_dismissed_by = None
        await db.commit()

    _do(client, work)
    assert _detail(client, inv_id) == (True, "2026-11-20T09:41:07+00:00", None)
    assert _list_row(client, inv_id) == (True, "2026-11-20T09:41:07+00:00", None)
    # A repeat Dismiss keeps the old time, and gives the old row no actor.
    again = _dismiss(client, inv_id)
    assert _fields(again.json()) == (True, "2026-11-20T09:41:07+00:00", None)
    assert _audit_kinds(client) == []

    res = _undo(client, inv_id)
    assert res.status_code == 200
    assert _audits(client)[0].args[2]["dismissed_by"] is None
    assert _stored(client, inv_id) == (None, None)
