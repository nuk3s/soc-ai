"""A hunt delete writes the audit record ``hunt_deleted`` first (decision 37 of the bulk plan).

A delete has no undo, so the record is the only trace of the hunt. The
record comes before the delete and is mutating, so it follows the fail policy
of the audit trail (``audit_fail_closed``, on by default). With the policy
on, a refused record answers 503 ``audit_unavailable`` and deletes nothing.
With the policy off, the logger drops the record and the delete goes on, as
for each mutating action.
The bulk delete writes one record for the hunts it deletes, and a running
hunt or an unknown id is in no record.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.audit.logger import AuditLogger
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store.models import Hunt

from tests.test_bulk_press import ORIGIN, Audit
from tests.test_hunt_archive import seed_hunt

ADMIN_PW = "hunt-delete-audit-admin-pw"


@pytest.fixture
def admin(settings_kratos: Settings) -> Iterator[TestClient]:
    settings = settings_kratos.model_copy(
        update={"api_auth_required": True, "bootstrap_admin_password": SecretStr(ADMIN_PW)}
    )
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        app = create_app()
        with TestClient(app) as client:
            app.state.audit = Audit()
            res = client.post(
                "/api/v1/login", json={"username": "admin", "password": ADMIN_PW}, headers=ORIGIN
            )
            assert res.status_code == 200, res.text
            yield client


def audit(client: TestClient) -> Audit:
    found: Audit = client.app.state.audit  # type: ignore[attr-defined]
    return found


def exists(client: TestClient, hunt_id: str) -> bool:
    async def go() -> bool:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await db.get(Hunt, hunt_id) is not None

    return asyncio.run(go())


def deleted_records(client: TestClient) -> list[tuple[dict[str, Any], bool]]:
    return [(p, m) for k, p, m in audit(client).records if k == "hunt_deleted"]


def test_the_delete_writes_the_record_before_the_hunt_goes(admin: TestClient) -> None:
    hunt_id = seed_hunt(admin, objective="Look for DNS tunnels on the mail relay")
    seen_at_record: list[bool] = []
    log_kind = audit(admin).log_kind

    async def spy(session_id: str, kind: str, payload: dict[str, Any], **kw: Any) -> None:
        if kind == "hunt_deleted":
            # The hunt is still in the store when the record lands.
            async with admin.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
                seen_at_record.append(await db.get(Hunt, hunt_id) is not None)
        await log_kind(session_id, kind, payload, **kw)

    audit(admin).log_kind = spy  # type: ignore[method-assign]
    res = admin.delete(f"/api/v1/hunts/{hunt_id}", headers=ORIGIN)
    assert res.status_code == 200, res.text
    assert not exists(admin, hunt_id)
    ((payload, mutating),) = deleted_records(admin)
    assert mutating is True
    assert payload["hunt_id"] == hunt_id
    assert payload["ids"] == [hunt_id]
    assert payload["objective"] == "Look for DNS tunnels on the mail relay"
    assert payload["status"] == "complete"
    assert seen_at_record == [True]


def test_a_refused_record_deletes_nothing(admin: TestClient) -> None:
    hunt_id = seed_hunt(admin)
    audit(admin).refuse_mutating = True
    res = admin.delete(f"/api/v1/hunts/{hunt_id}", headers=ORIGIN)
    assert res.status_code == 503, res.text
    assert res.json()["detail"]["reason"] == "audit_unavailable"
    assert exists(admin, hunt_id)
    # The control: the record lands, and the delete follows.
    audit(admin).refuse_mutating = False
    assert admin.delete(f"/api/v1/hunts/{hunt_id}", headers=ORIGIN).status_code == 200
    assert not exists(admin, hunt_id)


def test_a_running_hunt_writes_no_record(admin: TestClient) -> None:
    hunt_id = seed_hunt(admin, status="running")
    res = admin.delete(f"/api/v1/hunts/{hunt_id}", headers=ORIGIN)
    assert res.status_code == 409
    assert deleted_records(admin) == []
    assert exists(admin, hunt_id)


def test_the_bulk_delete_writes_one_record_of_the_hunts_it_deletes(admin: TestClient) -> None:
    first = seed_hunt(admin)
    second = seed_hunt(admin)
    running = seed_hunt(admin, status="running")
    res = admin.post(
        "/api/v1/hunts/bulk-delete",
        json={"hunt_ids": [first, second, running, "hunt-nobody"]},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    assert sorted(res.json()["deleted"]) == sorted([first, second])
    assert sorted(res.json()["not_found"]) == sorted([running, "hunt-nobody"])
    ((payload, mutating),) = deleted_records(admin)
    assert mutating is True
    assert sorted(payload["ids"]) == sorted([first, second])
    assert {h["hunt_id"] for h in payload["hunts"]} == {first, second}
    assert exists(admin, running)


def test_a_refused_record_stops_the_bulk_delete_with_zero_deletes(admin: TestClient) -> None:
    first = seed_hunt(admin)
    second = seed_hunt(admin)
    audit(admin).refuse_mutating = True
    res = admin.post(
        "/api/v1/hunts/bulk-delete", json={"hunt_ids": [first, second]}, headers=ORIGIN
    )
    assert res.status_code == 503, res.text
    assert res.json()["detail"]["reason"] == "audit_unavailable"
    assert exists(admin, first)
    assert exists(admin, second)


def test_a_bulk_delete_of_no_deletable_hunt_writes_no_record(admin: TestClient) -> None:
    running = seed_hunt(admin, status="running")
    res = admin.post("/api/v1/hunts/bulk-delete", json={"hunt_ids": [running]}, headers=ORIGIN)
    assert res.status_code == 200
    assert res.json() == {"deleted": [], "not_found": [running]}
    assert deleted_records(admin) == []


def _refusing_logger(client: TestClient, *, fail_closed: bool) -> AuditLogger:
    """The real AuditLogger over a grid that refuses each write."""
    settings = client.app.state.settings.model_copy(  # type: ignore[attr-defined]
        update={"audit_fail_closed": fail_closed}
    )
    elastic = AsyncMock()
    elastic._client.index.side_effect = RuntimeError("index refused")
    elastic._client.search.return_value = {"hits": {"hits": []}}
    logger = AuditLogger(settings, elastic)
    client.app.state.audit = logger  # type: ignore[attr-defined]
    return logger


@pytest.mark.parametrize("fail_closed", [True, False])
def test_the_delete_follows_the_fail_policy_of_the_audit_trail(
    admin: TestClient, fail_closed: bool
) -> None:
    """The real logger: the policy on stops the delete, and the policy off drops the record.

    The docstring of the route said that a failure the policy lets pass still
    stops the delete, and the code did not do that (review of lane D,
    finding 9). The policy is the one of each mutating record.
    """
    hunt_id = seed_hunt(admin)
    logger = _refusing_logger(admin, fail_closed=fail_closed)
    res = admin.delete(f"/api/v1/hunts/{hunt_id}", headers=ORIGIN)
    if fail_closed:
        assert res.status_code == 503, res.text
        assert res.json()["detail"]["reason"] == "audit_unavailable"
        assert exists(admin, hunt_id)
        assert (logger.write_health.aborted, logger.write_health.dropped) == (1, 0)
    else:
        assert res.status_code == 200, res.text
        assert not exists(admin, hunt_id)
        assert (logger.write_health.aborted, logger.write_health.dropped) == (0, 1)
