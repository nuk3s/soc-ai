"""The names of the changed settings, for "Copy test report" in the Help menu.

The answer goes into a text that a tester pastes into a report. It holds names
only: no value, no secret name and no name of a setting without a default.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.api.webui.routes_meta import changed_setting_names
from soc_ai.config import Settings
from soc_ai.main import create_app

from tests.conftest import _base_settings_kwargs
from tests.conftest_security import (  # noqa: F401 - pytest fixtures
    analyst_client,
    audit_client,
    audit_settings,
)

ROUTE = "/api/v1/about/changed-settings"
ROUTES_FILE = (
    Path(__file__).resolve().parents[1] / "frontend" / "src" / "lib" / "testReportRoutes.json"
)


def _settings(**over: object) -> Settings:
    return Settings(**{**_base_settings_kwargs(), **over})


def test_a_changed_setting_is_named_and_a_default_is_not() -> None:
    before = changed_setting_names(_settings())
    assert "update_check_enabled" not in before
    after = changed_setting_names(_settings(update_check_enabled=True))
    assert set(after) - set(before) == {"update_check_enabled"}


def test_an_empty_value_of_an_unset_setting_is_not_a_change() -> None:
    assert "es_username" not in changed_setting_names(_settings(es_username=""))
    assert "es_username" in changed_setting_names(_settings(es_username="reader"))


def test_a_secret_and_a_setting_with_no_default_stay_out() -> None:
    names = changed_setting_names(
        _settings(litellm_api_key=SecretStr("changeme"), notify_webhook_url=SecretStr("changeme"))
    )
    assert not {"litellm_api_key", "notify_webhook_url", "so_password", "so_host"} & set(names)


def test_the_commit_of_the_build_is_not_a_changed_setting() -> None:
    assert "soc_ai_commit" in Settings.model_fields
    assert "soc_ai_commit" not in changed_setting_names(_settings(soc_ai_commit="c0fb789d"))


def test_the_answer_holds_no_value(
    analyst: TestClient,
    audit_settings: Settings,  # noqa: F811
) -> None:
    audit_settings.so_ssh_host = "so-manager-7.example"
    audit_settings.es_username = "reader-7"
    audit_settings.internal_cidrs = ["192.0.2.0/24"]
    answer = analyst.get(ROUTE)
    assert answer.status_code == 200
    body = answer.json()
    assert set(body) == {"names"}
    assert {"so_ssh_host", "es_username", "internal_cidrs"} <= set(body["names"])
    # Each entry is the name of a setting, so no value can be in the list.
    assert set(body["names"]) <= set(Settings.model_fields)
    for value in ("so-manager-7", "reader-7", "192.0.2.0"):
        assert value not in answer.text


def test_no_session_gets_no_names(audit_client: TestClient) -> None:  # noqa: F811
    answer = audit_client.get(ROUTE)
    assert answer.status_code == 401
    assert "names" not in answer.json()


def test_the_console_knows_each_route_pattern() -> None:
    """The report names a failed request by its pattern, never by its path.

    The console reads the patterns from a file. A path that no pattern matches
    is stated as unknown, so a stale file loses facts and leaks nothing.
    """
    prefix = "/api/v1"
    with patch("soc_ai.main.get_settings", return_value=_settings()):
        paths = create_app().openapi()["paths"]
    served = sorted({p.removeprefix(prefix) for p in paths if p.startswith(prefix)})
    assert json.loads(ROUTES_FILE.read_text()) == served
