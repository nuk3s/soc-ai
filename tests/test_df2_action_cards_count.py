"""A scope with a failed count of the alerts names no count (NY2-05)."""

from __future__ import annotations

from unittest.mock import patch

from fastapi.testclient import TestClient

from tests.test_escalate_no_answer import (  # noqa: F401 - pytest fixtures
    _Grid,
    _scope,
    _seed_investigation,
    client,
    grid,
)


def test_a_scope_with_a_failed_count_states_no_count(client: TestClient, grid: _Grid) -> None:  # noqa: F811
    inv_id = _seed_investigation(client)
    with patch(
        "soc_ai.api.webui.routes_alert_actions.pair_alerts", side_effect=RuntimeError("no grid")
    ):
        scope = _scope(client, inv_id)
    assert (scope["count"], scope["pairAlerts"]) == (None, 0)
    assert scope["sentence"] == (
        "soc-ai cannot count the alerts now. The press opens one Security Onion case for this "
        "alert only. Security Onion marks the alert escalated and acknowledged."
    )
    # NEGATIVE CONTROL: a read that finds no other alert keeps its count.
    scope = _scope(client, inv_id)
    assert scope["count"] == 1
    assert "cannot count" not in scope["sentence"]
