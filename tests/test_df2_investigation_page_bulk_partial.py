"""A bulk acknowledge of alert groups states an incomplete read (X-05, review 1).

The bar of Alerts reads each group with the scan of the group acknowledge. A
skipped cluster gave a short answer with no error, so the press ended as
``done`` and each row got the green mark. The state ``partial`` gives the amber
message and no green mark (``bulkAckWhole`` of Alerts.tsx).

The data is synthetic.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.run_meter import note_partial_read
from soc_ai.webui.bulk_verbs import ItemResult

from tests.test_alert_group_bulk import (
    RULE_A,
    RULE_B,
    Grid,
    _flt,
    _plan,
    _press,
    _preview,
    _results,
    _tool,
    client,
)

__all__ = ["client"]


class ShortGrid(Grid):
    """A grid with one cluster that does not answer the reads of the rules of ``short``."""

    def __init__(self, groups: dict[str, int], short: set[str]) -> None:
        super().__init__(groups)
        self.short = short

    def _note(self, rule: str) -> None:
        # The client notes an accepted read with a gap (so_client.elastic).
        if rule in self.short:
            note_partial_read("1 of 2 clusters did not answer in full")

    async def fetch(self, *args: Any, **kw: Any) -> list[Any]:
        self._note(kw["rule_name"])
        return await super().fetch(*args, **kw)

    async def count(self, *args: Any, **kw: Any) -> int:
        self._note(kw["rule_name"])
        return await super().count(*args, **kw)


def _run(client: TestClient, grid: Grid, *rules: str) -> tuple[dict[str, Any], list[str]]:
    calls: list[str] = []
    press = _press(client, grid, _preview(client, grid, _flt(*rules)), _tool(None, calls))
    return press, calls


@pytest.mark.parametrize("short", [True, False], ids=["skipped_cluster", "whole_read"])
def test_a_press_with_an_incomplete_read_is_partial(client: TestClient, short: bool) -> None:
    grid = ShortGrid({RULE_A: 3, RULE_B: 2}, {RULE_B} if short else set())
    press, calls = _run(client, grid, RULE_A, RULE_B)
    # Each alert of the reads takes its write in both cases.
    assert (len(calls), press["alerts"], press["done"]) == (5, 5, 2)
    assert press["state"] == ("partial" if short else "done")
    assert press["read_incomplete"] is short
    assert press["read_incomplete_note"] == (
        "soc-ai did not read every alert of 1 alert group. Some alerts can still be open."
        if short
        else ""
    )
    flags = {i["id"]: i.get("read_incomplete", False) for i in _results(client, press["press_id"])}
    assert flags == {f"suricata|{RULE_A}": False, f"suricata|{RULE_B}": short}


def test_no_alert_in_an_incomplete_read_is_no_all_clear(client: TestClient) -> None:
    """The plan keeps the group, and the press does not say that no alert is open."""
    grid = ShortGrid({RULE_A: 0}, {RULE_A})
    plan = _plan(_preview(client, grid, _flt(RULE_A)), "acknowledge")
    assert (plan["applies"], plan["alerts"], plan["alerts_known"]) == (1, None, False)
    press, calls = _run(client, grid, RULE_A)
    assert calls == []
    assert press["state"] == "partial"
    (left,) = press["skipped"]
    assert left["reason"] == "read_incomplete"
    assert left["hint"] == (
        "soc-ai found no open alert of the group. It did not read every alert of the group. "
        "Some alerts can still be open."
    )
    # The hint states it, so the note does not say it again.
    assert press["read_incomplete_note"] == ""


def test_the_stored_result_keeps_the_fact() -> None:
    item = ItemResult("alert_group", "suricata|x", "done", alerts=1, read_incomplete=True)
    assert ItemResult.from_json(item.to_json()) == item
    assert "read_incomplete" not in ItemResult("alert_group", "suricata|x", "done").to_json()
