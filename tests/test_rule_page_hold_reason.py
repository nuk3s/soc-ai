"""The row of a rule on Needs you states why soc-ai holds a rule below High (NY-02).

The hold reason ``high_stakes`` covers a high or critical alert, and a malware
or exploit alert of any severity. A row with the tag Low stood under the chip
"High, critical, malware or exploit", and no text gave the cause.

The data is synthetic.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_rule_decisions as rules_route

from tests.test_rule_decision_api import client, seed  # noqa: F401 - the shared fixture
from tests.test_rule_decision_needs_you import groups  # noqa: F401 - the shared fixture
from tests.test_rule_decision_selection import RULE

SENTENCE = "soc-ai treats the alerts of this rule as malware or exploit alerts."


def _why(client: TestClient, severity: str | None, reason: str) -> dict[str, Any]:  # noqa: F811
    events = (
        [("alert_context", {"alert": {"severity_label": severity}})] if severity is not None else []
    )
    seed(client, "ev-1", reason=reason, events=events)
    items = client.get("/api/v1/needs-you/items").json()["items"]
    (rule,) = [i for i in items if i["type"] == "rule" and i["title"] == RULE]
    assert rule["severity"] == severity
    found: dict[str, Any] = rule
    return found


@pytest.mark.parametrize("severity", ["low", "medium"])
def test_the_row_of_a_rule_below_high_states_the_cause_of_the_hold(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
    severity: str,
) -> None:
    rule = _why(client, severity, "high_stakes")
    assert rule["why"] == (
        "soc-ai holds the acknowledge of 1 false positive of this rule. "
        f"It has checked evidence. {SENTENCE}"
    )


@pytest.mark.parametrize(
    ("severity", "reason"),
    [
        # NEGATIVE CONTROLS: the tag High gives the cause, an unknown severity
        # contradicts nothing, and another hold reason is no malware hold.
        ("high", "high_stakes"),
        ("critical", "high_stakes"),
        (None, "high_stakes"),
        ("low", "below_threshold"),
        ("low", "auto_ack_failed"),
    ],
)
def test_no_other_row_states_malware_or_an_exploit(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
    severity: str | None,
    reason: str,
) -> None:
    assert "malware" not in _why(client, severity, reason)["why"]


def test_the_cause_stands_before_the_end_of_a_standing_decision() -> None:
    words = rules_route.rule_why(
        2, 1, 1, "analyst", reasons={"high_stakes": 1, "uncited": 1}, severity="low"
    )
    assert words == (
        "soc-ai holds the acknowledge of 2 false positives of this rule. "
        f"1 has checked evidence, and 1 has weak evidence. {SENTENCE} "
        "An analyst ended the standing decision of this rule."
    )
