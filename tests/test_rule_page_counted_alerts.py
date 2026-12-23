"""The Acknowledge of the rule page writes the alerts that its label counted.

The button reads "Acknowledge 2 alerts in Security Onion", and the plan behind
it can be minutes old. An acknowledge has no undo, so the press names the
alerts of its plan, and the decision writes no other alert. The grid and the
write are fakes, and the data is synthetic.
"""

from __future__ import annotations

from unittest.mock import AsyncMock

from fastapi.testclient import TestClient

from tests.test_rule_decision_api import (  # noqa: F401 - the shared fixtures
    client,
    decide,
    decision_row,
    grid,
    seed,
    writer,
)
from tests.test_rule_decision_facts import _plan, page


def _written(write: AsyncMock) -> list[str]:
    return sorted(call.args[1]["alert_id"] for call in write.await_args_list)


def _two_alerts(client: TestClient) -> list[str]:  # noqa: F811
    """The rule holds 2 open alerts. The ids that the page counted."""
    for alert in ("ev-1", "ev-sib"):
        grid(client).add(alert)
    seed(client, "ev-1")
    plan = _plan(page(client), weak=False)
    assert plan["alerts"] + plan["inherit"] == 2
    counted: list[str] = plan["countedAlerts"]
    return counted


def test_an_alert_that_opened_after_the_page_read_stays_open(
    client: TestClient,  # noqa: F811
) -> None:
    counted = _two_alerts(client)
    for i in range(3):
        grid(client).add(f"late-{i}")
    # The page can read its cached plan: the label and the ids stay the same.
    assert _plan(page(client), weak=False)["countedAlerts"] == counted
    write = writer(client)
    answer = decide(client, write, countedAlerts=counted)
    assert answer.status_code == 202
    assert _written(write) == ["ev-1", "ev-sib"]
    record = page(client)["history"][0]
    assert (record["state"], record["alerts"], record["notCounted"]) == ("done", 2, 3)
    assert record["notCountedNote"] == (
        "3 more alerts stay open, because the button did not count them. "
        "To acknowledge them, select them on the Alerts page and press Acknowledge."
    )
    assert "counted_alerts" not in (decision_row(client, record["id"]).detail or {})


def test_a_new_false_positive_after_the_page_read_stays_open(
    client: TestClient,  # noqa: F811
) -> None:
    counted = _two_alerts(client)
    grid(client).add("late-own")
    late = seed(client, "late-own")
    write = writer(client)
    decide(client, write, countedAlerts=counted)
    assert _written(write) == ["ev-1", "ev-sib"]
    # Its investigation still waits on the page, so the next press can take it.
    facts = page(client)
    assert [s["id"] for s in facts["samples"]] == [late]
    assert _plan(facts, weak=False)["countedAlerts"] == ["late-own"]


def test_control_an_unchanged_grid_leaves_no_alert(client: TestClient) -> None:  # noqa: F811
    """POSITIVE CONTROL: each counted alert gets the write, and no note follows."""
    counted = _two_alerts(client)
    write = writer(client)
    decide(client, write, countedAlerts=counted)
    assert _written(write) == counted
    record = page(client)["history"][0]
    assert (record["notCounted"], record["notCountedNote"]) == (0, "")


def test_a_counted_alert_that_the_selection_does_not_hold_gets_no_write(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: the list of the page only narrows the selection."""
    counted = _two_alerts(client)
    grid(client).add("other-pair", src="198.51.100.7")
    write = writer(client)
    decide(client, write, countedAlerts=[*counted, "other-pair"])
    assert _written(write) == ["ev-1", "ev-sib"]
