"""The hunt list row states the assessment of the hunt (review 2026-12-06, N2).

The Lead 22 hunt answered "No malicious indication" in its narrative, and the
investigation of one finding confirmed a threat. The hunt page stated the
answer in the neutral tone. The list row read only the report field
``assessment``, which a report from before the field leaves empty, so the row
showed the red verdict count over the same hunt. ``stated_assessment`` is the
field, else the opening words of the narrative of a complete hunt. It is a
read for the row. The outcome does not read it.
"""

from __future__ import annotations

from typing import Any

import pytest
from soc_ai.api.webui.routes_hunts import _stated_assessment
from soc_ai.store.models import Hunt


def _hunt(
    *, narrative: str = "", report: dict[str, Any] | None = None, status: str = "complete"
) -> Hunt:
    return Hunt(
        id="H1", objective="o", kind="chat", status=status, narrative=narrative, report=report or {}
    )


@pytest.mark.parametrize(
    ("narrative", "expected"),
    [
        ("No malicious indication: one failed login.", "no_malicious_indication"),
        ("**Suspicious.** The host beacons on a fixed cadence.", "suspicious"),
        ("Malicious: the host ran a reverse shell.", "malicious"),
        ("Cannot determine: the grid holds no flow of the host.", "cannot_determine"),
    ],
)
def test_reads_the_opening_words_of_the_narrative(narrative: str, expected: str) -> None:
    assert _stated_assessment(_hunt(narrative=narrative)) == expected


def test_the_report_field_wins_over_the_narrative() -> None:
    hunt = _hunt(
        narrative="No malicious indication: one record.", report={"assessment": "malicious"}
    )
    assert _stated_assessment(hunt) == "malicious"


def test_negative_control_no_assessment_in_other_words() -> None:
    # A narrative that opens with other words states no assessment, and a hunt
    # that is not complete has no answer yet.
    assert _stated_assessment(_hunt(narrative="The hunt read 40 flows of the host.")) is None
    assert _stated_assessment(_hunt(narrative="No malicious indication.", status="running")) is None
