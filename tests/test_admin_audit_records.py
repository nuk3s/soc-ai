"""Audit records for the account actions and the setting changes (finding 6, 2026-12-12).

No account action and no settings change wrote an audit record. The audit
trail is documented as the record of every action. Each route below now
writes one record after its store write. The record names the actor, the
target and, for a setting, the old and the new value. No record holds a
password, a token value, a hash or the value of a secret setting.

The records fail open: a failed audit write logs one WARNING, and the action
stands. The operator must be able to repair the deployment while the audit
trail is down.

The data is synthetic: placeholder names, passwords and URLs.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any, get_args
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.api.webui._admin_audit import index_safe_text
from soc_ai.audit.logger import AuditLogger
from soc_ai.audit.schemas import AuditEvent, AuditKind
from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.store import auth as auth_svc
from soc_ai.store.models import ApiToken, User
from sqlalchemy import select

from tests.es_doubles import ES_DETECTED_AS_DATE, DynamicMappingES, es_detects_date
from tests.test_webui_api import _client

ADMIN_PW = "plant-admin-pw-7Q2x"
USER_PW = "plant-user-pw-9Z4k"
NEW_OWN_PW = "plant-own-new-pw-3L8m"
API_KEY_VALUE = "plant-api-key-value-5R1t"
WEBHOOK_URL = "https://hooks.example.test/plant-webhook-secret-6W0p"
DANGER_SECRET = "plant-es-password-2H7v"
WRONG_PW = "plant-wrong-pw-4K6n"
SECRET_KEY = "0Y5eLjMDakyujfxGcb5ijyW_GL4pkxv3gHqWkfanOz0="

NEW_KINDS = (
    "user_created",
    "user_role_changed",
    "user_disabled",
    "user_enabled",
    "user_password_reset",
    "user_password_changed",
    "api_token_created",
    "api_token_revoked",
    "setting_changed",
    "setting_cleared",
    "sign_in_locked",
    "password_change_locked",
)


class RecordingAudit:
    """An audit logger that keeps each record. It builds the real AuditEvent,
    so a kind outside AuditKind fails here as it fails in the real writer."""

    def __init__(self) -> None:
        self.records: list[AuditEvent] = []
        self.mutating: list[bool] = []

    async def log_kind(
        self,
        session_id: str,
        kind: str,
        payload: dict[str, Any],
        *,
        user: str = "unknown",
        mutating: bool = False,
        **extra: Any,
    ) -> None:
        self.records.append(
            AuditEvent(session_id=session_id, kind=kind, payload=payload, user=user, **extra)  # type: ignore[arg-type]
        )
        self.mutating.append(mutating)

    async def log(self, event: AuditEvent, *, mutating: bool = False) -> None:
        self.records.append(event)
        self.mutating.append(mutating)

    def of(self, kind: str) -> list[AuditEvent]:
        return [r for r in self.records if r.kind == kind]

    def dump(self) -> str:
        return "\n".join(r.model_dump_json() for r in self.records)


def _settings(settings_kratos: Settings) -> Settings:
    return settings_kratos.model_copy(
        update={
            "api_auth_required": True,
            "bootstrap_admin_password": SecretStr(ADMIN_PW),
            "config_secret_key": SecretStr(SECRET_KEY),
        }
    )


def _flag(value: bool) -> str:
    """A switch value as a setting record writes it."""
    return "true" if value else "false"


def _reset_throttles() -> None:
    auth_svc.login_throttle.reset()
    auth_svc.login_ip_throttle.reset()
    auth_svc.password_change_throttle.reset()


def _sign_in(client: TestClient, username: str, password: str) -> None:
    res = client.post("/api/v1/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text


@pytest.fixture
def admin(settings_kratos: Settings) -> Iterator[tuple[TestClient, RecordingAudit]]:
    """A client signed in as the bootstrap admin, with a recording audit logger."""
    _reset_throttles()
    try:
        for client in _client(_settings(settings_kratos)):
            _sign_in(client, "admin", ADMIN_PW)
            client.headers["Origin"] = "http://testserver"
            audit = RecordingAudit()
            client.app.state.audit = audit
            yield client, audit
    finally:
        _reset_throttles()


def _db(client: TestClient, work: Any) -> Any:
    async def run() -> Any:
        async with client.app.state.db_sessionmaker() as db:
            return await work(db)

    return asyncio.run(run())


def _user(client: TestClient, username: str) -> User:
    async def work(db: Any) -> User:
        row = await db.scalar(select(User).where(User.username == username))
        assert row is not None
        return row

    got: User = _db(client, work)
    return got


def _tokens(client: TestClient) -> list[ApiToken]:
    async def work(db: Any) -> list[ApiToken]:
        return list((await db.scalars(select(ApiToken))).all())

    got: list[ApiToken] = _db(client, work)
    return got


def _create_user(client: TestClient, username: str, role: str = "analyst") -> int:
    res = client.post(
        "/api/v1/config/users", json={"username": username, "password": USER_PW, "role": role}
    )
    assert res.status_code == 200, res.text
    return _user(client, username).id


def _assert_no_secret(audit: RecordingAudit, *secrets: str) -> None:
    dump = audit.dump()
    for secret in secrets:
        assert secret, "a planted secret must not be empty"
        assert secret not in dump, f"a record holds secret material: {secret[:6]}..."


def _only(audit: RecordingAudit, kind: str) -> AuditEvent:
    found = audit.of(kind)
    assert len(found) == 1, f"{kind}: {[r.kind for r in audit.records]}"
    return found[0]


def _assert_admin_actor(record: AuditEvent) -> None:
    assert record.user == "admin"
    assert record.payload["actor"] == "admin"
    assert record.payload["actor_role"] == "admin"


# ── Schema ──────────────────────────────────────────────────────────────────


def test_every_new_kind_is_a_declared_audit_kind() -> None:
    """A kind outside AuditKind fails AuditEvent validation, and the record is lost."""
    declared = set(get_args(AuditKind))
    assert set(NEW_KINDS) <= declared, sorted(set(NEW_KINDS) - declared)


# ── API tokens ──────────────────────────────────────────────────────────────


def test_create_token_writes_a_record_without_the_token(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    res = client.post("/api/v1/config/tokens", json={"name": "ci-bot"})
    assert res.status_code == 200, res.text
    raw = res.json()["token"]
    (token,) = _tokens(client)

    record = _only(audit, "api_token_created")
    _assert_admin_actor(record)
    assert record.payload["token_id"] == token.id
    assert record.payload["token_name"] == "ci-bot"
    assert record.session_id == "accounts"
    assert audit.mutating == [False]
    _assert_no_secret(audit, raw, raw.removeprefix("scai_"), token.token_hash, ADMIN_PW)
    assert hashlib.sha256(raw.encode()).hexdigest() == token.token_hash


def test_revoke_token_writes_a_record(admin: tuple[TestClient, RecordingAudit]) -> None:
    client, audit = admin
    raw = client.post("/api/v1/config/tokens", json={"name": "old-bot"}).json()["token"]
    (token,) = _tokens(client)

    res = client.post(f"/api/v1/config/tokens/{token.id}/revoke")
    assert res.status_code == 200, res.text

    record = _only(audit, "api_token_revoked")
    _assert_admin_actor(record)
    assert record.payload["token_id"] == token.id
    assert record.payload["token_name"] == "old-bot"
    _assert_no_secret(audit, raw, token.token_hash)


def test_revoke_of_an_unknown_token_writes_no_record(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    """The route answers ok for an unknown id. Nothing changed, so no record."""
    client, audit = admin
    res = client.post("/api/v1/config/tokens/987654/revoke")
    assert res.status_code == 200, res.text
    assert audit.of("api_token_revoked") == []


# ── Users ───────────────────────────────────────────────────────────────────


def test_create_user_writes_a_record_without_the_password(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    uid = _create_user(client, "grace", role="analyst")

    record = _only(audit, "user_created")
    _assert_admin_actor(record)
    assert record.payload["user_id"] == uid
    assert record.payload["username"] == "grace"
    assert record.payload["role"] == "analyst"
    _assert_no_secret(audit, USER_PW, _user(client, "grace").password_hash)


def test_a_refused_create_writes_no_record(admin: tuple[TestClient, RecordingAudit]) -> None:
    client, audit = admin
    res = client.post(
        "/api/v1/config/users", json={"username": "x", "password": USER_PW, "role": "root"}
    )
    assert res.status_code == 400
    assert audit.records == []


def test_set_role_writes_the_old_and_the_new_role(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    uid = _create_user(client, "grace", role="analyst")

    res = client.post(f"/api/v1/config/users/{uid}/set-role", json={"role": "admin"})
    assert res.status_code == 200, res.text

    record = _only(audit, "user_role_changed")
    _assert_admin_actor(record)
    assert record.payload["user_id"] == uid
    assert record.payload["username"] == "grace"
    assert record.payload["old_role"] == "analyst"
    assert record.payload["new_role"] == "admin"


def test_disable_and_enable_write_one_record_each(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    uid = _create_user(client, "grace")

    res = client.post(f"/api/v1/config/users/{uid}/toggle-disabled")
    assert res.status_code == 200 and res.json()["disabled"] is True, res.text
    res = client.post(f"/api/v1/config/users/{uid}/toggle-disabled")
    assert res.status_code == 200 and res.json()["disabled"] is False, res.text

    disabled = _only(audit, "user_disabled")
    enabled = _only(audit, "user_enabled")
    for record in (disabled, enabled):
        _assert_admin_actor(record)
        assert record.payload["user_id"] == uid
        assert record.payload["username"] == "grace"
    kinds = [r.kind for r in audit.records]
    assert kinds.index("user_disabled") < kinds.index("user_enabled")


def test_password_reset_writes_a_record_without_the_new_password(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    uid = _create_user(client, "grace")

    res = client.post(f"/api/v1/config/users/{uid}/reset-password")
    assert res.status_code == 200, res.text
    new_pw = res.json()["password"]

    record = _only(audit, "user_password_reset")
    _assert_admin_actor(record)
    assert record.payload["user_id"] == uid
    assert record.payload["username"] == "grace"
    _assert_no_secret(audit, new_pw, USER_PW, _user(client, "grace").password_hash)


def test_own_password_change_writes_a_record_without_either_password(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    _create_user(client, "grace")
    client.cookies.clear()
    _sign_in(client, "grace", USER_PW)
    audit.records.clear()

    res = client.post(
        "/api/v1/me/password",
        json={"current_password": USER_PW, "new_password": NEW_OWN_PW},
    )
    assert res.status_code == 200, res.text

    record = _only(audit, "user_password_changed")
    assert record.user == "grace"
    assert record.payload["actor"] == "grace"
    assert record.payload["actor_role"] == "analyst"
    assert record.payload["username"] == "grace"
    assert record.payload["user_id"] == _user(client, "grace").id
    _assert_no_secret(audit, USER_PW, NEW_OWN_PW, _user(client, "grace").password_hash)


# ── Settings ────────────────────────────────────────────────────────────────


def test_set_setting_writes_the_old_and_the_new_value(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    before = client.app.state.settings.auto_ack_fp_enabled

    res = client.post(
        "/api/v1/config/setting",
        json={"key": "auto_ack_fp_enabled", "value": "false" if before else "true"},
    )
    assert res.status_code == 200, res.text

    record = _only(audit, "setting_changed")
    _assert_admin_actor(record)
    assert record.session_id == "settings"
    assert record.payload["key"] == "auto_ack_fp_enabled"
    assert record.payload["secret"] is False
    assert record.payload["old"] == _flag(before)
    assert record.payload["new"] == _flag(not before)


def test_a_second_save_records_the_saved_value_as_old(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    for value in ("2", "3"):
        res = client.post(
            "/api/v1/config/setting", json={"key": "agent_request_limit", "value": value}
        )
        assert res.status_code == 200, res.text

    first, second = audit.of("setting_changed")
    assert first.payload["new"] == "2"
    assert second.payload["old"] == "2"
    assert second.payload["old_source"] == "db"
    assert second.payload["new"] == "3"


def test_setting_values_are_text_for_every_type(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    """A switch, a number and a URL all record their values as text.

    The audit index maps ``payload`` as ``flattened`` only when the audit
    credential may install the index template. Without that privilege the
    index uses dynamic mapping, and the first record of a day fixes the type
    of ``payload.old``. A boolean first and a URL second then makes the grid
    reject the second record, and the fail-open path drops it.
    """
    client, audit = admin
    before = client.app.state.settings.auto_ack_fp_enabled
    saves = (
        ("/api/v1/config/setting", {"key": "auto_ack_fp_enabled", "value": _flag(not before)}),
        ("/api/v1/config/setting", {"key": "agent_request_limit", "value": "7"}),
        (
            "/api/v1/config/danger/setting",
            {
                "key": "litellm_base_url",
                "value": "http://gateway.example.test:4000",
                "confirm": "litellm_base_url",
            },
        ),
    )
    for path, body in saves:
        res = client.post(path, json=body)
        assert res.status_code == 200, res.text
    for path in (
        "/api/v1/config/setting/auto_ack_fp_enabled",
        "/api/v1/config/setting/agent_request_limit",
        "/api/v1/config/danger/setting/litellm_base_url",
    ):
        res = client.delete(path)
        assert res.status_code == 200, res.text

    records = audit.of("setting_changed") + audit.of("setting_cleared")
    assert len(records) == 6
    values = [r.payload[side] for r in records for side in ("old", "new")]
    assert all(type(v) is str for v in values), values
    flags = {r.payload["new"] for r in records if r.payload["key"] == "auto_ack_fp_enabled"}
    assert flags == {"true", "false"}


def test_clear_setting_writes_a_record(admin: tuple[TestClient, RecordingAudit]) -> None:
    client, audit = admin
    before = client.app.state.settings.auto_ack_fp_enabled
    client.post(
        "/api/v1/config/setting",
        json={"key": "auto_ack_fp_enabled", "value": "false" if before else "true"},
    )

    res = client.delete("/api/v1/config/setting/auto_ack_fp_enabled")
    assert res.status_code == 200 and res.json()["removed"] is True, res.text

    record = _only(audit, "setting_cleared")
    _assert_admin_actor(record)
    assert record.payload["key"] == "auto_ack_fp_enabled"
    assert record.payload["old"] == _flag(not before)
    assert record.payload["new"] == _flag(before)


def test_clear_of_a_setting_with_no_override_writes_no_record(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    res = client.delete("/api/v1/config/setting/auto_ack_fp_enabled")
    assert res.status_code == 200 and res.json()["removed"] is False, res.text
    assert audit.records == []


def test_danger_setting_records_the_old_and_the_new_destination(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    """An egress destination: the LiteLLM gateway URL."""
    client, audit = admin
    old = str(client.app.state.settings.litellm_base_url)
    res = client.post(
        "/api/v1/config/danger/setting",
        json={
            "key": "litellm_base_url",
            "value": "http://gateway.example.test:4000",
            "confirm": "litellm_base_url",
        },
    )
    assert res.status_code == 200, res.text

    record = _only(audit, "setting_changed")
    _assert_admin_actor(record)
    assert record.payload["key"] == "litellm_base_url"
    assert record.payload["secret"] is False
    assert record.payload["old"] == old
    assert record.payload["new"] == "http://gateway.example.test:4000"

    res = client.delete("/api/v1/config/danger/setting/litellm_base_url")
    assert res.status_code == 200, res.text
    cleared = _only(audit, "setting_cleared")
    assert cleared.payload["old"] == "http://gateway.example.test:4000"
    assert cleared.payload["new"] == old


def test_a_url_setting_records_no_password(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    """Review 2026-12-12: a URL with a user and a password went into the record.

    The recording logger applies no redaction, as with AUDIT_REDACT off. Each
    SO analyst can read the audit indices, so the record must not depend on
    that setting.
    """
    client, audit = admin
    # The URL is joined from parts, so no line holds a credential form.
    planted = "S3cret" + "Pw"
    host = "@gateway.example.test:4000"
    url = "http://socai:" + planted + host
    masked = "http://socai:" + "[redacted]" + host
    res = client.post(
        "/api/v1/config/danger/setting",
        json={"key": "litellm_base_url", "value": url, "confirm": "litellm_base_url"},
    )
    assert res.status_code == 200, res.text
    res = client.delete("/api/v1/config/danger/setting/litellm_base_url")
    assert res.status_code == 200, res.text

    changed = _only(audit, "setting_changed")
    cleared = _only(audit, "setting_cleared")
    assert changed.payload["new"] == masked
    assert cleared.payload["old"] == masked
    _assert_no_secret(audit, planted)


def test_danger_secret_records_only_that_it_changed(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    res = client.post(
        "/api/v1/config/danger/setting",
        json={"key": "es_password", "value": DANGER_SECRET, "confirm": "es_password"},
    )
    assert res.status_code == 200, res.text
    res = client.delete("/api/v1/config/danger/setting/es_password")
    assert res.status_code == 200, res.text

    for kind in ("setting_changed", "setting_cleared"):
        record = _only(audit, kind)
        _assert_admin_actor(record)
        assert record.payload["key"] == "es_password"
        assert record.payload["secret"] is True
        assert "old" not in record.payload
        assert "new" not in record.payload
    _assert_no_secret(audit, DANGER_SECRET, "password123")


def test_api_key_save_and_clear_record_only_that_it_changed(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    keys = client.get("/api/v1/config/api-keys").json()
    key = keys[0]["key"]

    res = client.post("/api/v1/config/api-keys", json={"key": key, "value": API_KEY_VALUE})
    assert res.status_code == 200, res.text
    res = client.delete(f"/api/v1/config/api-keys/{key}")
    assert res.status_code == 200, res.text

    for kind in ("setting_changed", "setting_cleared"):
        record = _only(audit, kind)
        _assert_admin_actor(record)
        assert record.payload["key"] == key
        assert record.payload["secret"] is True
        assert "old" not in record.payload and "new" not in record.payload
    _assert_no_secret(audit, API_KEY_VALUE)


def test_webhook_save_and_clear_record_only_that_it_changed(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    res = client.post("/api/v1/config/notify/webhook", json={"value": WEBHOOK_URL})
    assert res.status_code == 200, res.text
    res = client.delete("/api/v1/config/notify/webhook")
    assert res.status_code == 200, res.text

    for kind in ("setting_changed", "setting_cleared"):
        record = _only(audit, kind)
        _assert_admin_actor(record)
        assert record.payload["key"] == "notify_webhook_url"
        assert record.payload["secret"] is True
        assert "old" not in record.payload and "new" not in record.payload
    _assert_no_secret(audit, WEBHOOK_URL, "plant-webhook-secret")


def test_clear_of_a_secret_that_is_not_set_writes_no_record(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    """A clear with nothing to clear changes nothing, so it writes no record."""
    client, audit = admin
    key = next(k["key"] for k in client.get("/api/v1/config/api-keys").json() if not k["isSet"])
    assert client.get("/api/v1/config/notify/webhook").json()["isSet"] is False

    res = client.delete(f"/api/v1/config/api-keys/{key}")
    assert res.status_code == 200, res.text
    res = client.delete("/api/v1/config/notify/webhook")
    assert res.status_code == 200, res.text

    assert audit.records == []


# ── Lockouts ────────────────────────────────────────────────────────────────


def test_sign_in_lockout_writes_one_record(admin: tuple[TestClient, RecordingAudit]) -> None:
    client, audit = admin
    client.cookies.clear()
    statuses = []
    for _ in range(7):
        res = client.post("/api/v1/login", json={"username": "admin", "password": WRONG_PW})
        statuses.append(res.status_code)
    assert statuses == [401] * 5 + [429] * 2

    record = _only(audit, "sign_in_locked")
    assert record.user == "anonymous"
    assert record.payload["actor"] == "anonymous"
    assert record.payload["username"] == "admin"
    assert record.payload["scope"] == "username"
    assert record.payload["address"]
    _assert_no_secret(audit, WRONG_PW, ADMIN_PW)


def test_sign_in_lockout_of_an_address_writes_a_record(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    client.cookies.clear()
    for i in range(20):
        res = client.post("/api/v1/login", json={"username": f"spray{i}", "password": WRONG_PW})
        assert res.status_code == 401, res.text

    record = _only(audit, "sign_in_locked")
    assert record.payload["scope"] == "address"
    assert record.payload["username"] == "spray19"
    _assert_no_secret(audit, WRONG_PW)


def test_password_change_lockout_writes_one_record(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    statuses = []
    for _ in range(6):
        res = client.post(
            "/api/v1/me/password",
            json={"current_password": WRONG_PW, "new_password": NEW_OWN_PW},
        )
        statuses.append(res.status_code)
    assert statuses == [400] * 5 + [429]

    record = _only(audit, "password_change_locked")
    _assert_admin_actor(record)
    assert record.payload["username"] == "admin"
    _assert_no_secret(audit, WRONG_PW, NEW_OWN_PW)


# ── Fail-open ───────────────────────────────────────────────────────────────


def test_a_failed_audit_write_does_not_block_the_action(
    admin: tuple[TestClient, RecordingAudit],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The operator must be able to repair the deployment while the trail is down."""
    client, _audit = admin
    broken = AsyncMock()
    broken.log_kind.side_effect = RuntimeError("audit index unavailable")
    client.app.state.audit = broken

    with caplog.at_level(logging.WARNING):
        res = client.post(
            "/api/v1/config/users",
            json={"username": "grace", "password": USER_PW, "role": "analyst"},
        )
    assert res.status_code == 200, res.text
    assert _user(client, "grace").role == "analyst"
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1, [r.getMessage() for r in warnings]
    assert "user_created" in warnings[0].getMessage()
    assert broken.log_kind.await_count == 1

    caplog.clear()
    with caplog.at_level(logging.WARNING):
        res = client.post(
            "/api/v1/config/setting", json={"key": "auto_ack_fp_enabled", "value": "true"}
        )
    assert res.status_code == 200, res.text
    assert client.app.state.settings.auto_ack_fp_enabled is True
    assert len([r for r in caplog.records if r.levelno == logging.WARNING]) == 1


def test_a_failed_grid_write_does_not_block_the_action_under_fail_closed(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    """The real AuditLogger, a grid that refuses the write, and audit_fail_closed on."""
    client, _audit = admin
    settings = client.app.state.settings
    assert settings.audit_fail_closed is True
    elastic = AsyncMock()
    elastic._client.index.side_effect = RuntimeError("index refused")
    elastic._client.search.return_value = {"hits": {"hits": []}}
    client.app.state.audit = AuditLogger(settings, elastic)

    res = client.post("/api/v1/config/tokens", json={"name": "during-outage"})
    assert res.status_code == 200, res.text
    assert [t.name for t in _tokens(client)] == ["during-outage"]
    assert elastic._client.index.await_count >= 1


def test_a_failed_admin_record_counts_as_a_lost_record_and_stops_no_action(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    """The record of the audit writes counts a failed admin record as dropped.

    An admin record fails open, so its failure stops no action. The health
    route and the doctor read ``aborted`` as the count of stopped actions. A
    failed admin record counted there would report an action that never stopped.
    """
    client, _audit = admin
    settings = client.app.state.settings
    assert settings.audit_fail_closed is True
    elastic = AsyncMock()
    elastic._client.index.side_effect = RuntimeError("index refused")
    elastic._client.search.return_value = {"hits": {"hits": []}}
    logger = AuditLogger(settings, elastic)
    client.app.state.audit = logger

    res = client.post("/api/v1/config/tokens", json={"name": "during-outage"})
    assert res.status_code == 200, res.text
    res = client.post(
        "/api/v1/config/setting", json={"key": "auto_ack_fp_enabled", "value": "true"}
    )
    assert res.status_code == 200, res.text

    health = logger.write_health
    assert (health.dropped, health.aborted) == (2, 0)
    assert health.state() == "failing"
    assert "stopped" not in health.losses_sentence()
    assert "lost 2 audit records" in health.losses_sentence()


def test_with_authentication_off_the_record_names_the_anonymous_caller(
    settings_kratos: Settings,
) -> None:
    """Authentication off lets every caller through the admin gate. The record
    then names the caller that soc-ai can see: no session, so anonymous."""
    settings = settings_kratos.model_copy(update={"api_auth_required": False})
    for client in _client(settings):
        audit = RecordingAudit()
        client.app.state.audit = audit
        res = client.post(
            "/api/v1/config/setting", json={"key": "auto_ack_fp_enabled", "value": "true"}
        )
        assert res.status_code == 200, res.text

        record = _only(audit, "setting_changed")
        assert record.user == "anonymous"
        assert record.payload["actor"] == "anonymous"
        assert record.payload["actor_role"] == "none"


# ── Date-shaped text ────────────────────────────────────────────────────────
#
# Review of 2026-12-12. Without the index template, Elasticsearch date
# detection maps a new string field as ``date`` when its first value looks like
# a date. A caller with no session chooses the username of a sign-in lock
# record, and an admin chooses a setting value. A record writes such a value
# in quotes as JSON text, so it can never set the type of a field.

DATE_TEXT = "2026-12-13"


def _string_values(record: AuditEvent) -> list[str]:
    values = [v for v in record.payload.values() if isinstance(v, str)]
    return [record.user, *values]


@pytest.mark.parametrize("text", ES_DETECTED_AS_DATE)
def test_the_guard_quotes_each_text_that_the_grid_read_as_a_date(text: str) -> None:
    """Each value that a real 8.17.4 grid mapped as ``date`` gets quotes."""
    safe = index_safe_text(text)
    assert safe == json.dumps(text)
    assert not es_detects_date(safe)


@pytest.mark.parametrize("text", ["4096", "backdoor", "192.0.2.9", "gateway-model", "admin"])
def test_the_guard_keeps_a_plain_text(text: str) -> None:
    assert index_safe_text(text) == text


def test_a_date_shaped_username_is_written_in_quotes(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    client.cookies.clear()
    for _ in range(5):
        res = client.post("/api/v1/login", json={"username": DATE_TEXT, "password": WRONG_PW})
        assert res.status_code == 401, res.text

    record = _only(audit, "sign_in_locked")
    assert record.payload["username"] == json.dumps(DATE_TEXT)
    assert json.loads(record.payload["username"]) == DATE_TEXT
    assert not any(es_detects_date(v) for v in _string_values(record))


def test_a_date_shaped_setting_value_is_written_in_quotes(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    for value in (DATE_TEXT, "gateway-model"):
        res = client.post("/api/v1/config/setting", json={"key": "oracle_model", "value": value})
        assert res.status_code == 200, res.text

    first, second = audit.of("setting_changed")
    assert first.payload["new"] == json.dumps(DATE_TEXT)
    assert second.payload["old"] == json.dumps(DATE_TEXT)
    assert second.payload["new"] == "gateway-model"
    for record in (first, second):
        assert not any(es_detects_date(v) for v in _string_values(record))


def test_a_text_that_starts_with_a_quote_is_written_as_json_too(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    """So a reader can tell a quoted value from a value that had quotes."""
    client, audit = admin
    typed = f'"{DATE_TEXT}"'
    res = client.post("/api/v1/config/setting", json={"key": "oracle_model", "value": typed})
    assert res.status_code == 200, res.text

    record = _only(audit, "setting_changed")
    assert json.loads(record.payload["new"]) == typed


def test_a_date_shaped_username_does_not_block_later_records_on_the_grid(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    """The review scenario in the month of the deploy, through the routes.

    This month's index exists already with dynamic mapping, so the logger uses
    it as it is. Five wrong sign-ins as ``2026-12-13`` write the lock record
    first. The account records that follow must still reach the grid.
    """
    client, _audit = admin
    settings = client.app.state.settings
    es = DynamicMappingES(template_allowed=False)
    es.make_index(f"{settings.audit_index_alias}-{datetime.now(UTC):%Y.%m}")
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=es):
        elastic = ElasticClient(settings)
    client.app.state.audit = AuditLogger(settings, elastic)
    admin_cookies = dict(client.cookies)

    client.cookies.clear()
    for _ in range(5):
        res = client.post("/api/v1/login", json={"username": DATE_TEXT, "password": WRONG_PW})
        assert res.status_code == 401, res.text
    client.cookies.update(admin_cookies)
    uid = _create_user(client, "backdoor")
    res = client.post(f"/api/v1/config/users/{uid}/toggle-disabled")
    assert res.status_code == 200, res.text
    res = client.post(f"/api/v1/config/users/{uid}/reset-password")
    assert res.status_code == 200, res.text

    assert es.refused == []
    assert [d["kind"] for d in es.docs] == [
        "sign_in_locked",
        "user_created",
        "user_disabled",
        "user_password_reset",
    ]


# ── The actor comes before the store write ──────────────────────────────────


def test_a_token_that_revokes_itself_is_named_in_the_record(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    """Authentication off: the caller is the token it sends as the bearer.

    The record named the caller after the revoke, when the token was no longer
    valid, so it said ``anonymous``. The route now names the caller first.
    """
    client, audit = admin
    raw = client.post("/api/v1/config/tokens", json={"name": "self-revoker"}).json()["token"]
    (token,) = _tokens(client)
    client.app.state.settings.api_auth_required = False
    client.cookies.clear()

    res = client.post(
        f"/api/v1/config/tokens/{token.id}/revoke",
        headers={"Authorization": f"Bearer {raw}"},
    )
    assert res.status_code == 200, res.text

    record = _only(audit, "api_token_revoked")
    assert record.user == "token:self-revoker"
    assert record.payload["actor"] == "token:self-revoker"
    assert record.payload["actor_role"] == "token"
    _assert_no_secret(audit, raw)


def _api_key(client: TestClient) -> str:
    key: str = client.get("/api/v1/config/api-keys").json()[0]["key"]
    return key


def _api_key_set(client: TestClient, key: str) -> bool:
    rows = client.get("/api/v1/config/api-keys").json()
    return bool(next(r for r in rows if r["key"] == key)["isSet"])


@pytest.mark.parametrize("route", ["revoke", "danger_clear", "api_key_clear", "webhook_clear"])
def test_a_fault_in_the_actor_lookup_changes_nothing(
    admin: tuple[TestClient, RecordingAudit], route: str
) -> None:
    """A store fault while the route names the caller answers 500 with no change.

    Before, the route made the change first and then named the caller, so the
    fault answered 500 for a change that stood and had no record.
    """
    client, _audit = admin
    if route == "revoke":
        client.post("/api/v1/config/tokens", json={"name": "keep-me"})
        (token,) = _tokens(client)
        module, path, method = "routes_admin", f"/api/v1/config/tokens/{token.id}/revoke", "post"
    elif route == "danger_clear":
        res = client.post(
            "/api/v1/config/danger/setting",
            json={
                "key": "litellm_base_url",
                "value": "http://gateway.example.test:4000",
                "confirm": "litellm_base_url",
            },
        )
        assert res.status_code == 200, res.text
        module, path, method = (
            "routes_config",
            "/api/v1/config/danger/setting/litellm_base_url",
            "delete",
        )
    elif route == "api_key_clear":
        key = _api_key(client)
        res = client.post("/api/v1/config/api-keys", json={"key": key, "value": API_KEY_VALUE})
        assert res.status_code == 200, res.text
        module, path, method = "routes_config", f"/api/v1/config/api-keys/{key}", "delete"
    else:
        res = client.post("/api/v1/config/notify/webhook", json={"value": WEBHOOK_URL})
        assert res.status_code == 200, res.text
        module, path, method = "routes_config", "/api/v1/config/notify/webhook", "delete"

    broken = AsyncMock(side_effect=RuntimeError("store unavailable"))
    with (
        patch(f"soc_ai.api.webui.{module}.request_actor", broken),
        pytest.raises(RuntimeError, match="store unavailable"),
    ):
        getattr(client, method)(path)

    if route == "revoke":
        (token,) = _tokens(client)
        assert token.revoked is False
    elif route == "danger_clear":
        danger = client.get("/api/v1/config/danger").json()
        row = next(r for r in danger if r["key"] == "litellm_base_url")
        assert row["value"] == "http://gateway.example.test:4000"
    elif route == "api_key_clear":
        assert _api_key_set(client, _api_key(client)) is True
    else:
        assert client.get("/api/v1/config/notify/webhook").json()["isSet"] is True


# ── Long text ───────────────────────────────────────────────────────────────
#
# A setting value has no length bound. A ``flattened`` field refuses a term
# above 32766 bytes, so a long value made the grid refuse the record, and the
# fail-open path dropped it while the change stood. A record now cuts each
# text to 2000 characters and writes the full length beside it.

LONG_VALUE = "detection-model-" + "x" * 40_000


def test_a_long_setting_value_is_cut_and_its_length_recorded(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    client, audit = admin
    for value in (LONG_VALUE, "gateway-model"):
        res = client.post("/api/v1/config/setting", json={"key": "oracle_model", "value": value})
        assert res.status_code == 200, res.text

    first, second = audit.of("setting_changed")
    assert first.payload["new"] == LONG_VALUE[:2000]
    assert first.payload["new_length"] == len(LONG_VALUE)
    assert "old_length" not in first.payload
    assert second.payload["old"] == LONG_VALUE[:2000]
    assert second.payload["old_length"] == len(LONG_VALUE)
    assert second.payload["new"] == "gateway-model"
    assert "new_length" not in second.payload


def test_a_long_setting_value_reaches_the_grid(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    """Through the real logger and a monthly index that maps payload as flattened."""
    client, _audit = admin
    settings = client.app.state.settings
    es = DynamicMappingES(template_allowed=True)
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=es):
        elastic = ElasticClient(settings)
    client.app.state.audit = AuditLogger(settings, elastic)

    res = client.post("/api/v1/config/setting", json={"key": "oracle_model", "value": LONG_VALUE})
    assert res.status_code == 200, res.text

    assert es.refused == []
    assert [d["kind"] for d in es.docs] == ["setting_changed"]


# ── A username in email form ────────────────────────────────────────────────


def test_a_username_in_email_form_is_redacted_and_the_id_names_the_account(
    admin: tuple[TestClient, RecordingAudit],
) -> None:
    """AUDIT_REDACT is on by default and replaces each email address in a payload.

    The policy stays: an email address is personal data, and the audit index is
    shared. The record of an account still names it by ``user_id``, and the
    ``user`` field outside the payload keeps the actor.
    """
    client, _audit = admin
    settings = client.app.state.settings
    assert settings.audit_redact is True
    es = DynamicMappingES(template_allowed=True)
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=es):
        elastic = ElasticClient(settings)
    client.app.state.audit = AuditLogger(settings, elastic)

    uid = _create_user(client, "carol@example.com")

    (doc,) = es.docs
    assert doc["kind"] == "user_created"
    assert doc["redacted"] is True
    assert doc["payload"]["username"] == "[REDACTED:email]"
    assert doc["payload"]["user_id"] == uid
    assert doc["user"] == "admin"
    assert "carol@example.com" not in json.dumps(doc["payload"])
