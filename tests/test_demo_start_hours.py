"""The script of the demo gives one result at each start hour.

The start moves the sample data by "now minus anchor". An incident of some hours then
falls on one UTC day or on two, and a tool that counts UTC days gives another number.

The tests have a file of their own, because a running demo of ``test_demo_model.py``
refuses the start of a second grid process.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from soc_ai.demo import model
from soc_ai.demo.fixtures import shift_iso

from tests.test_demo_model import (
    ALERTS,
    FIXTURES,
    SCRIPT,
    hold_the_entry,
    running,
    write_history,
)

# The alerts whose summary says that the pair of the alert is new.
NEW_PAIRS = [
    alert_id
    for alert_id, source in ALERTS.items()
    if "{pair.first}" in SCRIPT.entry(alert_id, model.rule_of(source)).summary  # type: ignore[union-attr]
]


@pytest.fixture(scope="module")
def history(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return write_history(tmp_path_factory.mktemp("history"))


# The start hours at which an incident of the story falls on two UTC days, at each minute. The
# upload of bkp01 does so from 13 to 20, and the Emotet traffic at 19.
TWO_DAYS = frozenset({14, 15, 16, 17, 19})


@pytest.mark.parametrize("hour", [4, 14, 15, 16, 17, 19, 21])
async def test_a_new_pair_stays_new_at_each_start_hour(
    hour: int, tmp_path: Path, history: Path
) -> None:
    """The start moves the sample data, so an incident can fall on two UTC days.

    An older anchor would put records after now, so the anchor moves up. The demo then
    looks like one that started at ``hour`` of today or of yesterday.
    """
    older = timedelta(hours=(datetime.now(UTC).hour - hour) % 24)
    sample = tmp_path / "fixtures.json"
    sample.write_text(
        json.dumps({**FIXTURES, "anchor": shift_iso(FIXTURES["anchor"], older)}), encoding="utf-8"
    )
    assert len(NEW_PAIRS) >= 8
    days = set()
    async with running(tmp_path, history, sample) as demo:
        for alert_id in NEW_PAIRS:
            results = await hold_the_entry(demo, alert_id)
            days.add(results["t_prevalence"]["distinct_days"])
    # The control: at these hours the tool counts two days for a pair that is new.
    if hour in TWO_DAYS:
        assert 2 in days
