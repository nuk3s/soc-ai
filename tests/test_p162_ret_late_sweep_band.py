"""The status of a selection names no severity (AL-11).

The server reads no severity for a selection, but the status held the severities
of the settings. The band of Alerts then could not tell a selection from a
scheduled sweep, and it named no severity for each of them. The data is synthetic.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.webui.autotriage import Target

from tests.test_webui_api import client

__all__ = ["client"]

_BAND = ["critical", "high", "unknown"]


async def _no_work(_state: Any, **_kwargs: Any) -> None:
    """The background work of a sweep, with no model."""


def _start(client: TestClient, body: dict[str, Any], targets: list[Target]) -> dict[str, Any]:
    async def ids(_state: Any, *, alert_ids: list[str]) -> tuple[list[Target], int]:
        return targets, 0

    async def sweep(_state: Any, **_kwargs: Any) -> tuple[list[Target], int, list[Any]]:
        return targets, 0, []

    with (
        patch("soc_ai.api.webui_api.at.plan_targets_for_ids", ids),
        patch("soc_ai.api.webui_api.at.plan_targets", sweep),
        patch("soc_ai.api.webui_api.at.run_auto_triage", _no_work),
    ):
        resp = client.post("/api/v1/auto-triage", json=body)
    assert resp.status_code == 200, resp.text
    status = dict(client.get("/api/v1/auto-triage").json())
    assert status["severities"] == resp.json()["severities"]
    return status


_ONE = [Target(alert_es_id="a", rule_name="", src_ip="", dst_ip="")]


@pytest.mark.parametrize("targets", [_ONE, []], ids=["starts", "empty"])
def test_a_selection_has_no_severities(client: TestClient, targets: list[Target]) -> None:
    status = _start(client, {"alert_ids": ["a"]}, targets)
    assert (status["severities"], status["active"]) == ([], bool(targets))


def test_a_selection_whose_read_failed_has_no_severities(client: TestClient) -> None:
    async def down(_state: Any, *, alert_ids: list[str]) -> Any:
        raise TimeoutError

    with patch("soc_ai.api.webui_api.at.plan_targets_for_ids", down):
        assert client.post("/api/v1/auto-triage", json={"alert_ids": ["a"]}).status_code == 503
    status = client.get("/api/v1/auto-triage").json()
    assert status["finished_at"], "the failed read is a finished sweep"
    assert status["severities"] == []


@pytest.mark.parametrize("targets", [_ONE, []], ids=["starts", "empty"])
@pytest.mark.parametrize(
    ("body", "band"), [({}, _BAND), ({"severities": ["low"]}, ["low"])], ids=["settings", "asked"]
)
def test_control_a_sweep_keeps_its_severities(
    client: TestClient, targets: list[Target], body: dict[str, Any], band: list[str]
) -> None:
    assert _start(client, body, targets)["severities"] == band
