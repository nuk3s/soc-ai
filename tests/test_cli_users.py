"""``soc-ai users``: the recovery path for an admin who cannot sign in.

A fresh install had no command that set a password. ``bootstrap_admin`` runs
only on an empty users table, so an admin locked out by a lost password had no
way back short of deleting the store (dogfood 2026-10-19, H1-D1).
"""

from __future__ import annotations

import asyncio
import os
import re
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from soc_ai.audit.write_health import AuditWriteHealth
from soc_ai.bootstrap_credential import bootstrap_credential_path
from soc_ai.config import Settings
from soc_ai.store import auth as auth_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import ApiToken, User, UserSession
from sqlalchemy import func, select


class _FakeAudit:
    """An audit logger that keeps each record and lands it."""

    def __init__(self) -> None:
        self.records: list[tuple[str, str, dict[str, Any], str]] = []
        self.write_health = AuditWriteHealth()

    async def log_kind(
        self, session_id: str, kind: str, payload: dict[str, Any], *, user: str = "unknown"
    ) -> None:
        self.records.append((session_id, kind, dict(payload), user))
        self.write_health.note_ok()


@pytest.fixture(autouse=True)
def fake_audit(monkeypatch: pytest.MonkeyPatch) -> _FakeAudit:
    """No test of this file reaches a grid unless it asks for one."""
    audit = _FakeAudit()
    monkeypatch.setattr("soc_ai.cli._account_audit_logger", lambda _s, _e: audit, raising=False)
    return audit


def _settings(settings_kratos: Settings, tmp_path: Path) -> Settings:
    return settings_kratos.model_copy(update={"soc_ai_data_dir": tmp_path / "data"})


async def _seed(settings: Settings) -> None:
    engine = make_engine(settings)
    await run_migrations(engine)
    async with make_sessionmaker(engine)() as db:
        admin = await auth_svc.create_user(db, "admin", "old-admin-pw", role="admin")
        await auth_svc.create_user(db, "jordan", "analyst-pw-1", role="analyst")
        await auth_svc.create_session(db, admin, 24)
        await auth_svc.create_api_token(db, "ci", admin.id)
    await engine.dispose()


async def _state(settings: Settings) -> tuple[str, int, int]:
    engine = make_engine(settings)
    async with make_sessionmaker(engine)() as db:
        admin = await db.scalar(select(User).where(User.username == "admin"))
        assert admin is not None
        sessions = await db.scalar(
            select(func.count()).select_from(UserSession).where(UserSession.user_id == admin.id)
        )
        live_tokens = await db.scalar(
            select(func.count()).select_from(ApiToken).where(ApiToken.revoked.is_(False))
        )
        out = (str(admin.password_hash), int(sessions or 0), int(live_tokens or 0))
    await engine.dispose()
    return out


def _run(monkeypatch: pytest.MonkeyPatch, settings: Settings, *argv: str) -> int:
    from soc_ai import cli

    monkeypatch.setattr("soc_ai.config.get_settings", lambda: settings)
    monkeypatch.setattr(sys, "argv", ["soc-ai", *argv])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    return int(exit_info.value.code or 0)


def test_reset_password_prints_a_new_password_once(
    settings_kratos: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = _settings(settings_kratos, tmp_path)
    asyncio.run(_seed(settings))
    sidecar = bootstrap_credential_path(settings)
    sidecar.parent.mkdir(parents=True, exist_ok=True)
    sidecar.write_text("old-admin-pw\n")

    assert _run(monkeypatch, settings, "users", "reset-password", "admin") == 0
    out = capsys.readouterr().out
    match = re.search(r"New password for admin: (\S+)", out)
    assert match, out
    new_pw = match.group(1)
    assert "Change password" in out

    pw_hash, sessions, live_tokens = asyncio.run(_state(settings))
    assert asyncio.run(auth_svc.verify_password(new_pw, pw_hash))
    assert not asyncio.run(auth_svc.verify_password("old-admin-pw", pw_hash))
    # The same effect as the console reset: sessions and tokens of the account end.
    assert sessions == 0
    assert live_tokens == 0
    assert "1 API token" in out
    # The generated password in the sidecar is dead, so the file goes.
    assert not sidecar.exists()


def test_reset_password_of_an_unknown_user_is_refused(
    settings_kratos: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = _settings(settings_kratos, tmp_path)
    asyncio.run(_seed(settings))
    before = asyncio.run(_state(settings))
    assert _run(monkeypatch, settings, "users", "reset-password", "nobody") == 2
    err = capsys.readouterr().err
    assert "nobody" in err
    assert "admin" in err and "jordan" in err
    assert asyncio.run(_state(settings)) == before


def test_users_list_names_each_account(
    settings_kratos: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = _settings(settings_kratos, tmp_path)
    asyncio.run(_seed(settings))
    assert _run(monkeypatch, settings, "users", "list") == 0
    out = capsys.readouterr().out
    assert re.search(r"admin\s+admin\s+enabled", out), out
    assert re.search(r"jordan\s+analyst\s+enabled", out), out


def test_users_with_no_subcommand_prints_help(
    settings_kratos: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = _settings(settings_kratos, tmp_path)
    assert _run(monkeypatch, settings, "users") == 2
    assert "reset-password" in capsys.readouterr().out


# ── the audit record of the CLI reset ─────────────────────────────────────────


def _admin_id(settings: Settings) -> int:
    async def _go() -> int:
        engine = make_engine(settings)
        async with make_sessionmaker(engine)() as db:
            admin = await db.scalar(select(User).where(User.username == "admin"))
            assert admin is not None
            out = int(admin.id)
        await engine.dispose()
        return out

    return asyncio.run(_go())


def test_reset_password_writes_the_record_of_the_console_reset(
    settings_kratos: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fake_audit: _FakeAudit,
) -> None:
    """The CLI reset writes the record that the console reset writes.

    ``POST /config/users/{id}/reset-password`` writes ``user_password_reset``
    with the user id and the username. The CLI wrote no record, so a reset on
    the host left no trace in the audit trail (review 2026-12-13). The actor
    is the CLI and the user of the shell.
    """
    settings = _settings(settings_kratos, tmp_path)
    asyncio.run(_seed(settings))
    admin_id = _admin_id(settings)
    monkeypatch.setattr("getpass.getuser", lambda: "ops-1")

    assert _run(monkeypatch, settings, "users", "reset-password", "admin") == 0
    captured = capsys.readouterr()
    new_pw = re.search(r"New password for admin: (\S+)", captured.out)
    assert new_pw, captured.out

    assert fake_audit.records == [
        (
            "accounts",
            "user_password_reset",
            {"actor": "cli:ops-1", "actor_role": "cli", "user_id": admin_id, "username": "admin"},
            "cli:ops-1",
        )
    ]
    # The new password goes to the operator once. It never goes into a record.
    assert new_pw.group(1) not in repr(fake_audit.records)
    assert "audit" not in captured.err.lower()


def test_reset_password_of_an_unknown_user_writes_no_record(
    settings_kratos: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake_audit: _FakeAudit,
) -> None:
    """NEGATIVE CONTROL. A refused reset changes nothing, so it writes no record."""
    settings = _settings(settings_kratos, tmp_path)
    asyncio.run(_seed(settings))
    assert _run(monkeypatch, settings, "users", "reset-password", "nobody") == 2
    assert fake_audit.records == []


@pytest.fixture
def silent_grid() -> Iterator[int]:
    """A port that takes a connection and never answers."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    try:
        yield int(srv.getsockname()[1])
    finally:
        srv.close()


@pytest.fixture
def refusing_grid() -> Iterator[int]:
    """A port that refuses each connection. The bind keeps each other process off it."""
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))  # No listen, so the kernel refuses.
        yield int(held.getsockname()[1])


def test_reset_password_stands_when_the_grid_does_not_answer(
    settings_kratos: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    silent_grid: int,
) -> None:
    """The record fails open, as in the API: the password changes, and one warning.

    The grid takes the connection and never answers, so the real audit logger
    meets its write budget. The command must end inside that budget with exit
    code 0, and the new password must work.
    """
    from soc_ai.audit.logger import AuditLogger

    settings = _settings(settings_kratos, tmp_path).model_copy(
        update={"es_hosts": [f"https://127.0.0.1:{silent_grid}"], "webui_grid_timeout_s": 1}
    )
    asyncio.run(_seed(settings))
    monkeypatch.setattr("soc_ai.cli._account_audit_logger", AuditLogger, raising=False)

    started = time.monotonic()
    assert _run(monkeypatch, settings, "users", "reset-password", "admin") == 0
    assert time.monotonic() - started < 20
    captured = capsys.readouterr()
    new_pw = re.search(r"New password for admin: (\S+)", captured.out)
    assert new_pw, captured.out
    pw_hash, _sessions, _tokens = asyncio.run(_state(settings))
    assert asyncio.run(auth_svc.verify_password(new_pw.group(1), pw_hash))

    warnings = [line for line in captured.err.splitlines() if "audit" in line.lower()]
    assert len(warnings) == 1, captured.err
    assert "user_password_reset" in warnings[0]
    assert "did not answer" in warnings[0]


def test_reset_password_prints_one_warning_on_a_real_stderr(
    settings_kratos: Settings, tmp_path: Path, refusing_grid: int
) -> None:
    """One warning for one lost record, on the stderr that an operator reads.

    pytest holds the log records of a test, so only a separate process shows
    what reaches a terminal. Without ``cli._log_warnings_held``, the audit
    logger adds two log warnings of its own for one refused write: one for the
    index template and one for the record. Checked on 2026-12-13: three lines.
    """
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("SOC_AI_", "SO_", "ES_", "LITELLM_", "API_", "AUDIT_"))
    }
    env.update(
        {
            "SOC_AI_DATA_DIR": str(tmp_path / "data"),
            "SO_HOST": "https://127.0.0.1:19443",
            "SO_USERNAME": "verify",
            "SO_PASSWORD": "verify",
            "ES_HOSTS": f"https://127.0.0.1:{refusing_grid}",
            "LITELLM_BASE_URL": "http://127.0.0.1:14000",
        }
    )
    # The process finds the same store through SOC_AI_DATA_DIR.
    asyncio.run(_seed(_settings(settings_kratos, tmp_path)))

    proc = subprocess.run(
        [sys.executable, "-m", "soc_ai", "users", "reset-password", "admin"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        cwd=tmp_path,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    assert "New password for admin:" in proc.stdout
    warnings = [line for line in proc.stderr.splitlines() if "audit" in line.lower()]
    assert len(warnings) == 1, proc.stderr
    assert "user_password_reset" in warnings[0]
    assert "could not connect to the grid" in warnings[0]
