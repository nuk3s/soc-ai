"""The investigation routes of lane C: the Archived view, the archive state, the delete record.

* ``GET /investigations?archived=only`` lists the archived runs, and the
  default list leaves them out. Each row carries ``archived``.
* ``GET /investigations/{id}`` answers ``archived: {at, by, reason}`` or null.
* ``DELETE /investigations/{id}`` writes the audit record
  ``investigation_deleted`` before the delete. A refused record stops the
  delete with 503 and the row stays (fail-closed). The control: an audit
  trail that answers lets the delete through.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.audit.logger import AuditWriteError
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import archive as archive_store
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation
from sqlalchemy import update

ORIGIN = {"Origin": "http://testserver"}


class Audit:
    """An audit logger that keeps each record in order, and can refuse a mutating one."""

    def __init__(self) -> None:
        self.records: list[tuple[str, dict[str, Any], bool]] = []
        self.refuse_mutating = False

    async def log_kind(
        self, session_id: str, kind: str, payload: dict[str, Any], **kw: Any
    ) -> None:
        if kw.get("mutating") and self.refuse_mutating:
            raise AuditWriteError("the audit index did not answer")
        self.records.append((kind, payload, bool(kw.get("mutating"))))


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as c:
            app.state.audit = Audit()
            yield c


def _run(client: TestClient, work: Any) -> Any:
    return asyncio.run(work(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]


def _audit(client: TestClient) -> Audit:
    found: Audit = client.app.state.audit  # type: ignore[attr-defined]
    return found


def _seed(client: TestClient, names: list[str]) -> list[str]:
    async def work(maker: Any) -> list[str]:
        ids = []
        async with maker() as db:
            for n, name in enumerate(names):
                inv = await inv_svc.create(
                    db, alert_es_id=f"alert-arch-{n}", started_by="seed", rule_name=name
                )
                ids.append(inv.id)
            await db.execute(
                update(Investigation).where(Investigation.id.in_(ids)).values(status="complete")
            )
            await db.commit()
        return ids

    found: list[str] = _run(client, work)
    return found


def _archive(client: TestClient, ids: list[str]) -> None:
    async def work(maker: Any) -> None:
        async with maker() as db:
            await archive_store.archive(
                db, Investigation, ids, by="casey", reason="old_no_action", press_id=7
            )

    _run(client, work)


def test_the_archived_view_lists_the_archived_runs_only(client: TestClient) -> None:
    live, gone = _seed(client, ["ET LIVE RULE", "ET ARCHIVED RULE"])
    _archive(client, [gone])

    default = client.get("/api/v1/investigations", params={"since": "1970-01-01T00:00:00Z"})
    assert default.status_code == 200, default.text
    assert [r["id"] for r in default.json()["rows"]] == [live]
    assert default.json()["rows"][0]["archived"] is None

    only = client.get(
        "/api/v1/investigations", params={"archived": "only", "since": "1970-01-01T00:00:00Z"}
    )
    assert only.status_code == 200, only.text
    rows = only.json()["rows"]
    assert [r["id"] for r in rows] == [gone]
    assert only.json()["total"] == 1
    assert rows[0]["archived"]["by"] == "casey"
    assert rows[0]["archived"]["reason"] == "old_no_action"
    assert rows[0]["archived"]["at"].endswith("Z")

    both = client.get(
        "/api/v1/investigations", params={"archived": "include", "since": "1970-01-01T00:00:00Z"}
    )
    assert {r["id"] for r in both.json()["rows"]} == {live, gone}

    bad = client.get("/api/v1/investigations", params={"archived": "everything"})
    assert bad.status_code == 422


def test_the_read_by_id_states_the_archive(client: TestClient) -> None:
    live, gone = _seed(client, ["ET LIVE RULE", "ET ARCHIVED RULE"])
    _archive(client, [gone])

    archived = client.get(f"/api/v1/investigations/{gone}")
    assert archived.status_code == 200, archived.text
    state = archived.json()["archived"]
    assert state["by"] == "casey"
    assert state["reason"] == "old_no_action"
    assert state["at"].endswith("Z")

    # The control: a live run answers null.
    assert client.get(f"/api/v1/investigations/{live}").json()["archived"] is None


def test_the_delete_writes_its_record_before_the_delete(client: TestClient) -> None:
    (inv_id,) = _seed(client, ["ET DELETED RULE"])
    res = client.delete(f"/api/v1/investigations/{inv_id}", headers=ORIGIN)
    assert res.status_code == 200, res.text
    kinds = [(k, m) for k, _p, m in _audit(client).records if k == "investigation_deleted"]
    assert kinds == [("investigation_deleted", True)]
    payload = next(p for k, p, _m in _audit(client).records if k == "investigation_deleted")
    assert payload["investigation_id"] == inv_id
    assert payload["rule_name"] == "ET DELETED RULE"
    assert client.get(f"/api/v1/investigations/{inv_id}").status_code == 404


def test_a_refused_delete_record_stops_the_delete(client: TestClient) -> None:
    (inv_id,) = _seed(client, ["ET KEPT RULE"])
    _audit(client).refuse_mutating = True
    res = client.delete(f"/api/v1/investigations/{inv_id}", headers=ORIGIN)
    assert res.status_code == 503
    assert res.json()["detail"]["reason"] == "audit_unavailable"
    # Fail-closed: the row stays.
    _audit(client).refuse_mutating = False
    assert client.get(f"/api/v1/investigations/{inv_id}").status_code == 200


def test_the_delete_of_a_running_investigation_writes_no_record(client: TestClient) -> None:
    (inv_id,) = _seed(client, ["ET RUNNING RULE"])

    async def work(maker: Any) -> None:
        async with maker() as db:
            await db.execute(
                update(Investigation).where(Investigation.id == inv_id).values(status="running")
            )
            await db.commit()

    _run(client, work)
    res = client.delete(f"/api/v1/investigations/{inv_id}", headers=ORIGIN)
    assert res.status_code == 409
    assert not [k for k, _p, _m in _audit(client).records if k == "investigation_deleted"]
