"""GET /api/v1/auto-triage states the switch of automatic acknowledge (panel of 1.6.2, M11).

Status did not say whether automatic acknowledge is on, because GET /config is
for an admin. The status of Auto-Investigate is open to an analyst and holds the
pause of automatic acknowledge, so it holds the switch and the threshold too.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store.auth import SESSION_COOKIE
from soc_ai.webui import autotriage as at

PATH = "/api/v1/auto-triage"


@contextmanager
def _client(settings: Settings, **update: object) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings.model_copy(update=update)),
        TestClient(create_app()) as client,
    ):
        yield client


def test_the_default_is_off_with_the_threshold(settings_kratos: Settings) -> None:
    with _client(settings_kratos) as client:
        body = client.get(PATH).json()
    assert body["auto_ack_enabled"] is False
    assert body["auto_ack_threshold"] == 0.7


def test_the_switch_and_the_threshold_follow_the_live_settings(settings_kratos: Settings) -> None:
    with _client(settings_kratos) as client:
        # A change in Settings applies with no restart, so the route reads the
        # settings of the app and keeps no copy.
        live = client.app.state.settings  # type: ignore[attr-defined]
        live.auto_ack_fp_enabled = True
        live.auto_ack_fp_threshold = 0.85
        body = client.get(PATH).json()
        assert (body["auto_ack_enabled"], body["auto_ack_threshold"]) == (True, 0.85)
        live.auto_ack_fp_enabled = False
        assert client.get(PATH).json()["auto_ack_enabled"] is False


def test_the_demo_acknowledges_nothing(settings_kratos: Settings) -> None:
    with _client(settings_kratos, auto_ack_fp_enabled=True) as client:
        assert client.get(PATH).json()["auto_ack_enabled"] is True
        client.app.state.settings.soc_ai_demo = True  # type: ignore[attr-defined]
        assert client.get(PATH).json()["auto_ack_enabled"] is False


def test_a_pause_shows_only_while_the_switch_is_on(settings_kratos: Settings) -> None:
    since = datetime.now(UTC) - timedelta(minutes=5)
    with _client(settings_kratos) as client:
        state = client.app.state  # type: ignore[attr-defined]
        with patch.object(
            type(at.get_status(state).write_pause),
            "status_fields",
            lambda _self: {
                "ack_paused_since": since.isoformat(),
                "ack_paused_until": None,
                "ack_pause_cause": "audit",
            },
        ):
            state.settings.auto_ack_fp_enabled = True
            assert client.get(PATH).json()["ack_paused_since"] == since.isoformat()
            # An operator turned the switch off during a pause. A pause of a
            # write that never starts is no news.
            state.settings.auto_ack_fp_enabled = False
            body = client.get(PATH).json()
            assert body["ack_paused_since"] is None
            assert body["ack_pause_cause"] is None


def test_an_analyst_reads_the_switch(settings_kratos: Settings) -> None:
    async def session(client: TestClient) -> str:
        from soc_ai.store import auth as auth_svc

        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            user = await auth_svc.create_user(db, "analyst-status", "longpassword1", role="analyst")
            return await auth_svc.create_session(db, user, ttl_hours=24)

    with _client(
        settings_kratos,
        api_auth_required=True,
        bootstrap_admin_password=SecretStr("pw-status-1"),
    ) as client:
        assert client.get(PATH).status_code == 401
        client.cookies.set(SESSION_COOKIE, asyncio.run(session(client)))
        response = client.get(PATH)
        assert response.status_code == 200
        assert response.json()["auto_ack_enabled"] is False
        # The full settings stay with the admin.
        assert client.get("/api/v1/config").status_code == 403


def test_each_answer_leaves_out_the_pause_while_the_switch_is_off(
    settings_kratos: Settings,
) -> None:
    """The Alerts page builds its sentence from the answer of a start, too."""
    since = datetime.now(UTC) - timedelta(minutes=5)
    fields = {"ack_paused_since": since.isoformat(), "ack_pause_cause": "grid"}
    with _client(settings_kratos) as client:
        state = client.app.state  # type: ignore[attr-defined]
        status = at.get_status(state)
        with patch.object(type(status.write_pause), "status_fields", lambda _self: fields):
            status.active = True  # The start then answers with the status and plans nothing.
            for enabled, expected in ((True, since.isoformat()), (False, None)):
                state.settings.auto_ack_fp_enabled = enabled
                answers = [
                    client.get(PATH),
                    client.post(PATH, json={}),
                    client.post(f"{PATH}/stop"),
                ]
                assert [r.json()["ack_paused_since"] for r in answers] == [expected] * 3
                assert {r.json()["auto_ack_enabled"] for r in answers} == {enabled}
