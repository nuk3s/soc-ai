"""The rule items of Needs you after an acknowledge (dogfood round 2, R2-RANGE-3).

After "Acknowledge this alert" on the last open false positive of a rule, the
toast "Next that waits on you" named that rule. GET /needs-you/items read the
summary of the rules from a cache of 30 seconds, so it still listed the rule
5 seconds after the write. An executed action now drops that cache, and the
next read is fresh. A press that wrote nothing keeps the cache.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app

from tests.test_ack_rule_expected import _press
from tests.test_dogfood_20261006_investigation import _GROUP, _ack_fixture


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


def _cache(client: TestClient) -> object:
    return getattr(client.app.state, "_rule_summary_cache", None)  # type: ignore[attr-defined]


def test_an_executed_acknowledge_drops_the_cached_summary_of_the_rules(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    client.app.state._rule_summary_cache = (time.monotonic(), "stale")  # type: ignore[attr-defined]
    resp, calls = _press(client, inv_id, {"scope": "alert"}, _GROUP)
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "executed"
    assert calls
    assert _cache(client) is None


def test_control_a_press_that_wrote_nothing_keeps_the_cache(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    held = (time.monotonic(), "held")
    client.app.state._rule_summary_cache = held  # type: ignore[attr-defined]
    resp, calls = _press(client, inv_id, {"scope": "group", "expected": 2}, _GROUP)
    assert resp.status_code == 409, resp.text
    assert calls == []
    assert _cache(client) == held
