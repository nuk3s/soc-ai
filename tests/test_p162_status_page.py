"""An analyst reads the switch and the interval of two jobs (SS-02, decision D-35).

Status showed the state Unknown beside a fresh result: the switches of continuous
Auto-Investigate and of the dossier sweep came from GET /config, which is for an
admin. The two status answers now state the switch and the interval, and nothing
else of the settings.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store.auth import SESSION_COOKIE

TRIAGE = "/api/v1/auto-triage"
SWEEP = "/api/v1/dossiers/sweep-health"


@contextmanager
def _client(settings: Settings, **update: object) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings.model_copy(update=update)),
        TestClient(create_app()) as client,
    ):
        yield client


def test_an_analyst_reads_the_switch_and_the_interval_of_both_jobs(
    settings_kratos: Settings,
) -> None:
    async def session(client: TestClient) -> str:
        from soc_ai.store import auth as auth_svc

        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            user = await auth_svc.create_user(db, "analyst-jobs", "longpassword1", role="analyst")
            return await auth_svc.create_session(db, user, ttl_hours=24)

    with _client(
        settings_kratos,
        api_auth_required=True,
        bootstrap_admin_password=SecretStr("pw-jobs-1"),
        auto_triage_schedule_enabled=True,
        auto_triage_schedule_interval_minutes=15,
        dossier_enabled=True,
        dossier_schedule_enabled=True,
        dossier_schedule_interval_hours=6,
    ) as client:
        for path in (TRIAGE, SWEEP):
            assert client.get(path).status_code == 401
        client.cookies.set(SESSION_COOKIE, asyncio.run(session(client)))
        triage = client.get(TRIAGE).json()
        sweep = client.get(SWEEP).json()
        # The full settings stay with the admin.
        assert client.get("/api/v1/config").status_code == 403
    assert triage["schedule_enabled"] is True
    assert triage["schedule_interval_minutes"] == 15
    assert sweep["schedule_enabled"] is True
    assert sweep["schedule_interval_hours"] == 6


def test_the_switches_follow_the_live_settings(settings_kratos: Settings) -> None:
    with _client(settings_kratos) as client:
        assert client.get(TRIAGE).json()["schedule_enabled"] is False
        assert client.get(SWEEP).json()["schedule_enabled"] is False
        # A change in Settings applies with no restart.
        live = client.app.state.settings  # type: ignore[attr-defined]
        live.auto_triage_schedule_enabled = True
        live.dossier_enabled = True
        live.dossier_schedule_enabled = True
        assert client.get(TRIAGE).json()["schedule_enabled"] is True
        assert client.get(SWEEP).json()["schedule_enabled"] is True


@pytest.mark.parametrize(
    ("built", "scheduled", "expected"),
    [(True, True, True), (True, False, False), (False, True, False), (False, False, False)],
)
def test_the_dossier_sweep_is_on_only_with_both_switches(
    settings_kratos: Settings, built: bool, scheduled: bool, expected: bool
) -> None:
    with _client(
        settings_kratos, dossier_enabled=built, dossier_schedule_enabled=scheduled
    ) as client:
        assert client.get(SWEEP).json()["schedule_enabled"] is expected
