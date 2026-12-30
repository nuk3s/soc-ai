"""A second escalate names the case of the first one (NY2-04)."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_actions

from tests.test_escalate_no_answer import (  # noqa: F401 - pytest fixtures
    _execute,
    _Grid,
    _seed_investigation,
    client,
    grid,
)


def test_a_second_escalate_names_the_case_of_the_first(client: TestClient, grid: _Grid) -> None:  # noqa: F811
    inv_id = _seed_investigation(client)
    first = _execute(client, inv_id)
    assert (first["status"], first["repeated"]) == ("executed", False)
    again = _execute(client, inv_id)
    assert grid.creates == 1
    assert again["repeated"] is True
    assert again["detail"] == (
        f"This investigation is escalated already. {first['detail']} "
        "soc-ai did not open a second case."
    )
    assert "case-1" in again["detail"]


@pytest.mark.parametrize(
    ("record", "middle"),
    [
        ({"detail": "soc-ai created case c-9"}, " soc-ai created case c-9."),
        ({"case_id": "c-9"}, " The case is c-9."),
        ({}, ""),
        # The stored detail of a press that found the case ends with the same fact.
        (
            {
                "detail": "This alert is already on Security Onion case c-9. "
                "soc-ai opened no second case."
            },
            " This alert is already on Security Onion case c-9.",
        ),
    ],
)
def test_the_words_of_a_repeated_escalate(record: dict[str, Any], middle: str) -> None:
    assert routes_actions._repeat_detail("escalate_to_case", record) == (
        f"This investigation is escalated already.{middle} soc-ai did not open a second case."
    )
    # NEGATIVE CONTROL: an acknowledge and a comment keep their text.
    for tool in ("ack_alert", "add_case_comment"):
        assert (
            routes_actions._repeat_detail(tool, record)
            == "Already executed. soc-ai did not repeat it."
        )
