"""The facts of the rows of Needs you (lane needs-you-page, second visual dogfood).

An investigation of a High finding with no alert showed no severity and stood
last in its group (P-02).

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import needs_you_facts as ny_facts
from soc_ai.api.webui import routes_meta
from soc_ai.api.webui.needs_you_facts import UntriagedGroups
from soc_ai.store.models import Hunt

from tests.test_needs_you_items_facts import (  # noqa: F401 - client is a fixture
    LEASED,
    OUTSIDE,
    _by_id,
    _context,
    _do,
    _items,
    client,
    seed_run,
)

_HUNT = "a" * 32


async def _hunt(db: Any, *findings: Any) -> None:
    db.add(
        Hunt(
            id=_HUNT,
            objective="Look for lateral movement.",
            status="complete",
            started_by="analyst1",
            report={"findings": list(findings)},
        )
    )
    await db.commit()


def _finding(severity: Any) -> dict[str, Any]:
    return {"title": "Suspect activity: web-1", "severity": severity, "hosts": ["web-1"]}


def test_an_investigation_of_a_finding_has_the_severity_of_the_finding(
    client: TestClient,  # noqa: F811
) -> None:
    async def work(db: Any) -> tuple[str, str]:
        await _hunt(db, _finding("low"), _finding("High"))
        medium = await seed_run(
            db,
            "alert-medium",
            verdict="needs_more_info",
            context=_context("alert-medium", LEASED, OUTSIDE, "medium"),
        )
        found = await seed_run(
            db, "finding-1", verdict="needs_more_info", context=None, finding=(_HUNT, 1)
        )
        return medium, found

    medium, found = _do(client, work)
    body = _items(client)
    assert _by_id(body)[found]["severity"] == "high"
    # It stands above the Medium row.
    assert [i["id"] for i in body["items"] if i["id"] in (medium, found)] == [found, medium]


def test_an_alert_keeps_its_own_severity(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL. The alert of the investigation decides before the finding."""

    async def work(db: Any) -> str:
        await _hunt(db, _finding("critical"))
        return await seed_run(
            db,
            "alert-low",
            verdict="needs_more_info",
            context=_context("alert-low", LEASED, OUTSIDE, "low"),
            finding=(_HUNT, 0),
        )

    run = _do(client, work)
    assert _by_id(_items(client))[run]["severity"] == "low"


@pytest.mark.parametrize(
    ("findings", "ordinal"),
    [
        pytest.param([_finding("urgent")], 0, id="a word outside the order"),
        pytest.param([_finding(None)], 0, id="no severity"),
        pytest.param([_finding("high")], 4, id="no such finding"),
        pytest.param(["text"], 0, id="a finding that is no record"),
    ],
)
def test_a_severity_that_the_hunt_does_not_state_stays_empty(
    client: TestClient,  # noqa: F811
    findings: list[Any],
    ordinal: int,
) -> None:
    """NEGATIVE CONTROL. A value that soc-ai does not hold is null, never a guess."""

    async def work(db: Any) -> str:
        await _hunt(db, *findings)
        return await seed_run(
            db, "finding-x", verdict="needs_more_info", context=None, finding=(_HUNT, ordinal)
        )

    run = _do(client, work)
    assert _by_id(_items(client))[run]["severity"] is None


def test_the_bell_names_a_dependency_as_status_does() -> None:
    """One outage had five names for two dependencies (WK2-03, decision E-23)."""
    source = (Path(__file__).parents[1] / "frontend/src/lib/depRows.ts").read_text()
    rows = dict(re.findall(r"\{ key: '(\w+)', name: '([^']+)' \}", source))
    for key in ("es", "so"):
        assert routes_meta._DEP_LABEL[key] == rows[key]


@pytest.mark.parametrize(
    ("groups", "title"),
    [
        (UntriagedGroups(1), "1 alert group has no verdict"),
        (UntriagedGroups(2), "2 alert groups have no verdict"),
        (UntriagedGroups(200, floor=True), "At least 200 alert groups have no verdict"),
        (
            UntriagedGroups(3, incomplete="one node did not answer"),
            "At least 3 alert groups have no verdict",
        ),
        # NEGATIVE CONTROL: a High group keeps the lead.
        (
            UntriagedGroups(2, severe=(("high", "ET MALWARE Example"),)),
            "1 alert group of High severity has no verdict",
        ),
    ],
)
def test_the_row_of_the_alert_groups_leads_with_its_count(
    groups: UntriagedGroups, title: str
) -> None:
    """The row repeated the words of its group heading (NY2-13)."""
    assert ny_facts.alert_group_title(groups) == title


def test_the_cap_states_what_soc_ai_counts() -> None:
    assert routes_meta.ALERT_CAP_SENTENCE == (
        "soc-ai counts only the last 30 days of this time range."
    )


def test_a_finding_of_info_severity_states_it(client: TestClient) -> None:  # noqa: F811
    """P-05: the page has a heading for Info, so the row states it."""

    async def work(db: Any) -> str:
        await _hunt(db, _finding("info"))
        return await seed_run(
            db, "finding-info", verdict="needs_more_info", context=None, finding=(_HUNT, 0)
        )

    run = _do(client, work)
    assert _by_id(_items(client))[run]["severity"] == "info"
