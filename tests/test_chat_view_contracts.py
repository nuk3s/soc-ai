"""The counts of two chat lists obey the page that their link opens (integrated review 2026-12-15).

* The record type ``rules`` read the rule decisions, so a store with 106
  rule items and no decision stated 0 rules beside a link to a page with
  106. Each row id was a decision id that the get route did not know. The
  view now reads the rule items of Needs you, and each row id is the rule
  key.
* The record type ``hunts`` sent a status word that ``GET /hunts`` drops,
  and the chat stated the count of all hunts. The view now refuses a status
  outside the words of the list with ``bad_filter``.

The data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store.models import Hunt
from soc_ai.webui import rule_decisions as rd

from tests.chat_action_helpers import ORIGIN, app_client, run
from tests.test_rule_decision_selection import seed_fp

LEFT = "ET VIEW left rule"
OPEN = "ET VIEW open rule"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


def _view(client: TestClient, record_type: str, **body: Any) -> dict[str, Any]:
    res = client.post(
        "/api/v1/probe/view", json={"record_type": record_type, **body}, headers=ORIGIN
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def test_the_rules_list_counts_the_rule_items(client: TestClient) -> None:
    async def work(maker: Any) -> None:
        for n, rule in enumerate((LEFT, OPEN, "ET VIEW third rule")):
            await seed_fp(maker, f"view-{n}", rule=rule)

    run(client, work)
    # A store with no rule decision: the page lists 3 rule items.
    page = client.get("/api/v1/needs-you/items", params={"type": "rule"}).json()
    assert page["matching"] == 3
    out = _view(client, "rules", typed={})
    assert out["total"] == 3
    assert out["console_href"].endswith("type=rule")
    keys = {row["id"] for row in out["rows"]}
    assert keys == {rd.rule_key(r) for r in (LEFT, OPEN, "ET VIEW third rule")}

    # A rule that the analyst left open leaves Needs you and the chat list.
    key = rd.rule_key(LEFT)
    res = client.post(
        f"/api/v1/rule-decisions/{key}", json={"decision": "leave_open"}, headers=ORIGIN
    )
    assert res.status_code in (200, 202), res.text
    out = _view(client, "rules", typed={})
    assert out["total"] == 2
    assert key not in {row["id"] for row in out["rows"]}

    # Each listed id reads on the get route and links the rule page.
    row = out["rows"][0]
    assert row["href"] == f"/needs-you/rule/{row['id']}"
    got = _view(client, "rules", id=row["id"])
    assert got.get("error") is None, got
    assert got["id"] == row["id"]


def test_an_unknown_status_of_hunts_refuses(client: TestClient) -> None:
    async def work(maker: Any) -> None:
        now = datetime.now(UTC).replace(tzinfo=None)
        async with maker() as db:
            for n, status in enumerate(("complete", "complete", "complete", "error")):
                db.add(
                    Hunt(
                        id=f"hunt-{n}",
                        objective=f"objective {n}",
                        kind="chat",
                        status=status,
                        created_at=now - timedelta(hours=n + 1),
                        started_by="seed",
                    )
                )
            await db.commit()

    run(client, work)
    assert _view(client, "hunts", typed={"status": "error"})["total"] == 1
    assert _view(client, "hunts", typed={"status": "complete"})["total"] == 3
    for word in ("failed", "completed", "Complete"):
        out = _view(client, "hunts", typed={"status": word})
        assert out.get("error") == "bad_filter", (word, out)
        assert "complete" in out["hint"] and "error" in out["hint"]
