"""The select-all of Needs you takes the items that Needs you lists (integrated review, 2026-12-15).

Under the scope ``needs_you`` a filter with no reason took every
investigation and every active campaign of the store. "Select all that
match the filter" then acknowledged and archived records that the page did
not list. The scope now decides the targets of each type on the server:

* The preview counts by type equal ``counts_by_type`` of ``GET
  /needs-you/items``, for the filter of the page and for each type chip.
* An Acknowledge of the select-all takes the rule path: the hold of weak
  evidence applies, and a rule decision records the press.
* A filter that names a rule, a reason, a verdict, a search or a severity
  takes no record of a type that cannot apply it.
* A closed campaign is no target of the select-all.

The grid and the Security Onion write are fakes, and the data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store.models import Investigation
from sqlalchemy import select

from tests.test_campaign_bulk_handler import _close as _close_campaigns
from tests.test_campaign_bulk_handler import _seed as _seed_campaigns
from tests.test_campaign_facts import OUTSIDE, seed_run
from tests.test_rule_bulk_handler import (
    WRITE_PATH,
    archived,
    audit,
    execute,
    plan_of,
    preview,
    seed,
    wait,
    writer,
)
from tests.test_rule_decision_api import _client

ORIGIN = {"Origin": "http://testserver"}


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos.model_copy(update={"auto_ack_fp_enabled": True}))


def _seed_queue(client: TestClient) -> None:
    """Two rules with open false positives, one investigation that waits, six that do not."""
    seed(client, "a-conf-1", "ET BULK rule-a")
    seed(client, "a-conf-2", "ET BULK rule-a")
    for i in range(3):
        seed(client, f"a-weak-{i}", "ET BULK rule-a", reason="uncited")
    for i in range(2):
        seed(client, f"b-weak-{i}", "ET BULK rule-b", reason="below_threshold", confidence=0.4)

    async def work() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            for i in range(6):
                await seed_run(
                    db,
                    f"benign-{i}",
                    src=OUTSIDE,
                    dst=OUTSIDE,
                    rule=f"Benign {i}",
                    verdict="benign",
                    event_hours_ago=1 + i,
                )
            await seed_run(
                db,
                "nmi-0",
                src=OUTSIDE,
                dst=OUTSIDE,
                rule="NMI",
                verdict="needs_more_info",
                event_hours_ago=30,
            )

    asyncio.run(work())


def _counts(client: TestClient, **query: Any) -> dict[str, int]:
    res = client.get("/api/v1/needs-you/items", params=query)
    assert res.status_code == 200, res.text
    counts: dict[str, int] = res.json()["counts_by_type"]
    return {k: v for k, v in counts.items() if v and k != "alert_group"}


def _rule_names(client: TestClient) -> dict[str, str]:
    async def work() -> dict[str, str]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            rows = await db.execute(select(Investigation.id, Investigation.rule_name))
            return {str(r[0]): str(r[1]) for r in rows.all()}

    found: dict[str, str] = asyncio.run(work())
    return found


def test_the_preview_of_the_select_all_counts_the_items_of_the_page(client: TestClient) -> None:
    _seed_queue(client)
    page = _counts(client)
    assert page == {"investigation": 1, "rule": 2}
    assert preview(client, filter={})["by_type"] == page
    for chip in ("investigation", "rule"):
        answer = preview(client, filter={"types": [chip]})
        assert answer["by_type"] == _counts(client, type=[chip]), chip


def test_the_archive_of_the_select_all_takes_no_record_that_the_page_does_not_list(
    client: TestClient,
) -> None:
    _seed_queue(client)
    answer = preview(client, filter={})
    res = execute(client, answer, "archive", reason="old_no_action")
    assert res.status_code in (200, 202), res.text
    names = _rule_names(client)
    gone = sorted(names[i] for i in archived(client))
    assert not [n for n in gone if n.startswith("Benign")], gone


def test_the_acknowledge_of_the_select_all_holds_the_weak_evidence(client: TestClient) -> None:
    _seed_queue(client)
    answer = preview(client, filter={})
    assert plan_of(answer, "acknowledge")["applies"] == 1
    write = writer(client)
    with (
        patch(WRITE_PATH, write),
        patch("soc_ai.api.webui.routes_actions.execute_write_tool", write),
    ):
        res = execute(client, answer, "acknowledge")
        assert res.status_code in (200, 202), res.text
        wait(client, res.json()["press_id"])
    assert sorted(write.calls) == ["a-conf-1", "a-conf-2"]
    assert "rule_decision_made" in audit(client).kinds()


@pytest.mark.parametrize(
    ("flt", "by_type"),
    [
        ({"rules": ["ET BULK rule-a"]}, {"rule": 1}),
        ({"reasons": ["below_threshold"]}, {"rule": 1}),
        ({"types": ["investigation"], "rules": ["ET BULK rule-a"]}, {}),
        ({"types": ["investigation"], "severity": ["critical"]}, {}),
    ],
)
def test_a_filter_takes_no_record_of_a_type_that_cannot_apply_it(
    client: TestClient, flt: dict[str, Any], by_type: dict[str, int]
) -> None:
    _seed_queue(client)
    res = client.post(
        "/api/v1/bulk/preview", json={"scope": "needs_you", "filter": flt}, headers=ORIGIN
    )
    if not by_type:
        # Nothing matches: the preview answers with no target, or refuses.
        assert res.status_code in (200, 422), res.text
        if res.status_code == 200:
            assert res.json()["by_type"] == {}
        return
    assert res.status_code == 200, res.text
    assert res.json()["by_type"] == by_type


def test_a_closed_campaign_is_no_target_of_the_select_all(client: TestClient) -> None:
    ids = _seed_campaigns(client, two=True)
    assert len(ids) == 2
    _close_campaigns(client, ids[:1])
    page = _counts(client)
    assert page.get("campaign") == 1
    answer = preview(client, filter={"types": ["campaign"]})
    assert answer["by_type"] == {"campaign": 1}
    assert [s["id"] for s in answer["sample"]] == [str(ids[1])]
    assert preview(client, filter={})["by_type"] == page
