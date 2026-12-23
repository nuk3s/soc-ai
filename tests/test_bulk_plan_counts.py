"""The counts and the reads of a bulk plan (integrated review 2026-12-15).

* ``alerts_planned`` of a press adds the alerts of each option that the press
  turned on, as the label of the button does. A press with ``include_weak``
  read "Acknowledged 3 of 1 alert." while it worked.
* A preview of the rule items reads the open false positives once for each
  open or archived set, and the true positive pairs with one batch read. It
  read the open set once for each verb and the pairs once for each rule.
* The Acknowledge plan of the campaigns reads the close scope of each closed
  campaign with a bounded gather. It read them one after the other.

The data is synthetic.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient
from soc_ai.campaigns import events as campaign_events
from soc_ai.webui import rule_decisions as rd

from tests.test_campaign_bulk_handler import _close, _seed
from tests.test_campaign_bulk_handler import client as campaign_client  # noqa: F401
from tests.test_rule_bulk_handler import (  # noqa: F401
    WRITE_PATH,
    client,
    plan_of,
    preview,
    seed,
    wait,
    writer,
)

ORIGIN = {"Origin": "http://testserver"}

RULE = "ET PLAN weak rule"


def test_alerts_planned_adds_the_options_of_the_press(client: TestClient) -> None:  # noqa: F811
    seed(client, "conf-1", RULE, reason="high_stakes")
    seed(client, "weak-1", RULE, reason="below_threshold", confidence=0.4)
    seed(client, "weak-2", RULE, reason="uncited")
    found = preview(client, filter={"types": ["rule"]})
    ack = plan_of(found, "acknowledge")
    assert ack["alerts"] == 1
    assert ack["options"]["include_weak"]["adds_alerts"] == 2
    expected = ack["applies"] + ack["options"]["include_weak"]["adds_items"]
    mock = writer(client)
    with patch(WRITE_PATH, mock), patch("soc_ai.api.webui.routes_actions.execute_write_tool", mock):
        res = client.post(
            "/api/v1/bulk/execute",
            json={
                "token": found["token"],
                "verb": "acknowledge",
                "expected": expected,
                "options": {"include_weak": True},
            },
            headers=ORIGIN,
        )
        assert res.status_code == 202, res.text
        first = res.json()
        press = wait(client, first["press_id"])
    assert first["alerts_planned"] == 3
    assert (press["alerts"], press["alerts_planned"]) == (3, 3)


def test_a_rule_preview_reads_each_set_once(client: TestClient) -> None:  # noqa: F811
    for n in range(4):
        seed(client, f"fp-{n}", f"{RULE} {n}", reason="high_stakes")
    counts = {"open": 0, "pairs": 0, "batch": 0}
    real_open = rd.open_false_positives
    real_pairs = rd.true_positive_pairs
    real_batch = rd.true_positive_pairs_of

    async def open_fps(*a: Any, **k: Any) -> Any:
        counts["open"] += 1
        return await real_open(*a, **k)

    async def pairs(*a: Any, **k: Any) -> Any:
        counts["pairs"] += 1
        return await real_pairs(*a, **k)

    async def batch(*a: Any, **k: Any) -> Any:
        counts["batch"] += 1
        return await real_batch(*a, **k)

    with (
        patch.object(rd, "open_false_positives", open_fps),
        patch.object(rd, "true_positive_pairs", pairs),
        patch.object(rd, "true_positive_pairs_of", batch),
    ):
        found = preview(client, filter={"types": ["rule"]})
    assert found["by_type"] == {"rule": 4}
    assert plan_of(found, "acknowledge")["applies"] == 4
    assert plan_of(found, "dismiss")["applies"] == 4
    assert plan_of(found, "archive")["applies"] == 4
    # The resolve reads the rules once. The four plans read the open set once
    # and the archived set once, and the pairs with one batch read.
    assert counts["open"] <= 3, counts
    assert counts["pairs"] == 0, counts
    assert counts["batch"] <= 2, counts


def test_the_campaign_plan_reads_the_close_scopes_at_once(campaign_client: TestClient) -> None:  # noqa: F811
    """The plan reads the close scope of each closed campaign with a bounded gather."""
    ids = _seed(campaign_client, two=True)
    assert len(ids) == 2
    _close(campaign_client, ids)
    state = {"reads": 0, "in_flight": 0, "peak": 0}

    async def slow(*_a: Any, **_k: Any) -> Any:
        state["reads"] += 1
        state["in_flight"] += 1
        state["peak"] = max(state["peak"], state["in_flight"])
        await asyncio.sleep(0.2)
        state["in_flight"] -= 1
        return campaign_events.CloseScope(alerts=3, rules=1)

    with patch.object(campaign_events, "read_close_scope", slow):
        res = campaign_client.post(
            "/api/v1/bulk/preview",
            json={"scope": "campaigns", "ids": [{"type": "campaign", "id": str(i)} for i in ids]},
            headers=ORIGIN,
        )
    assert res.status_code == 200, res.text
    ack = plan_of(res.json(), "acknowledge")
    assert (ack["applies"], ack["alerts"]) == (2, 6)
    assert state["reads"] == 2
    assert state["peak"] == 2
