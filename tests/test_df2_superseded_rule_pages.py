"""A verdict of a person on a newer failed investigation, on each page (X-03, decision E-26).

An analyst set a verdict on the newer investigation of an alert, which had
failed. Needs you and the entity page still asked for a verdict on the older
one, and the page of the older one still took each write. The data is
synthetic: documentation addresses and invented names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.campaigns import service as campaign_svc
from soc_ai.config import Settings
from soc_ai.hunting import earlier
from soc_ai.main import create_app
from soc_ai.store import investigations as inv_svc
from soc_ai.store import rule_decisions as rd_store
from soc_ai.store.models import Investigation
from soc_ai.webui.alerts_query import GroupPage
from sqlalchemy import select

_ADDRESS = "198.51.100.249"
_RULE = "ET TEST superseded rule"
_FAILED = ("error", "cancelled", "interrupted")


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            yield test_client


def _do(client: TestClient, work: Callable[[Any], Awaitable[Any]]) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:
            out = await work(db)
            await db.commit()
            return out

    return asyncio.run(go())


def _seed(client: TestClient, run_id: str, *, hours: float, **fields: Any) -> str:
    at = (datetime.now(UTC) - timedelta(hours=hours)).replace(tzinfo=None)
    row: dict[str, Any] = {
        "alert_es_id": "ev-1",
        "kind": "suricata",
        "rule_name": _RULE,
        "started_by": "t",
        "src_ip": "10.20.50.41",
        "dest_ip": _ADDRESS,
        "status": "complete",
        "verdict": "needs_more_info",
        "confidence": 0.4,
        "report": {},
        "created_at": at,
        "finished_at": at,
        "event_at": at,
    }

    async def work(db: Any) -> None:
        db.add(Investigation(id=run_id, **(row | fields)))

    _do(client, work)
    return run_id


def _pair(client: TestClient, status: str = "error", **older: Any) -> None:
    """A complete investigation, and a newer one of the same alert that failed."""
    _seed(client, "older", hours=3, **older)
    _seed(client, "newer", hours=1, status=status, verdict=None, confidence=None, report=None)


def _override(client: TestClient, run_id: str, verdict: str) -> Any:
    return client.post(
        f"/api/v1/investigations/{run_id}/override",
        json={"verdict": verdict, "rationale": "The owner confirmed the change."},
    )


def _ask(client: TestClient, path: str, **params: Any) -> Any:
    with patch("soc_ai.webui.alerts_query.fetch_groups", AsyncMock(return_value=GroupPage([], 0))):
        res = client.get(f"/api/v1/{path}", params=params)
    assert res.status_code == 200, res.text
    return res.json()


def _asks(client: TestClient) -> dict[str, Any]:
    """What each reader of the queue holds: the ids, or the count."""
    listed = _ask(client, "investigations", needs_you="true")["rows"]
    items = _ask(client, "needs-you/items")["items"]
    entity = _ask(client, f"entity/{_ADDRESS}")
    of_entity = _ask(client, "investigations", entity=_ADDRESS, needs_you="true")["rows"]
    return {
        "list": [r["id"] for r in listed],
        "Needs you": [i["id"] for i in items if i["type"] == "investigation"],
        "count": _ask(client, "needs-you")["needs_more_info"],
        "entity": entity["summary"]["waitingCount"],
        "entity list": [r["id"] for r in of_entity],
    }


def _held(*ids: str) -> dict[str, Any]:
    found = list(ids)
    return {
        "list": found,
        "Needs you": found,
        "count": len(found),
        "entity": len(found),
        "entity list": found,
    }


def _current(client: TestClient) -> set[str]:
    return {r["id"] for r in _ask(client, "investigations")["rows"] if r["isPrimary"]}


@pytest.mark.parametrize("status", _FAILED)
def test_each_page_takes_the_verdict_of_the_analyst_on_the_failed_investigation(
    client: TestClient, status: str
) -> None:
    _pair(client, status)
    # The failed one alone replaces nothing: the older one waits on each page.
    assert _asks(client) == _held("older")
    assert _current(client) == {"older"}
    assert _ask(client, "investigations/older")["supersededBy"] is None

    assert _override(client, "newer", "false_positive").status_code == 200

    assert _asks(client) == _held()
    assert _current(client) == {"newer"}
    page = _ask(client, "investigations/older")
    assert page["supersededBy"] == "newer"
    # The banner of the older page states the verdict of the analyst.
    assert page["supersededRun"] == {
        "id": "newer",
        "status": "complete",
        "verdict": "false_positive",
        "conf": 1.0,
    }
    assert _ask(client, "investigations/newer")["supersededBy"] is None
    # The older one is a record now, so the server refuses a write on it.
    refused = _override(client, "older", "true_positive")
    assert refused.status_code == 409
    assert refused.json()["detail"]["invId"] == "newer"


def test_a_chat_verdict_counts_and_its_undo_brings_the_older_one_back(client: TestClient) -> None:
    _pair(client)

    async def apply(db: Any) -> dict[str, Any]:
        inv = await db.get(Investigation, "newer")
        before = inv_svc.verdict_snapshot(inv)
        await inv_svc.resolve(
            db,
            "newer",
            verdict="false_positive",
            confidence=0.9,
            rationale=None,
            recommended_actions=None,
            resolved_by="analyst1",
        )
        return before

    async def undo(db: Any) -> None:
        inv = await db.get(Investigation, "newer")
        await inv_svc.restore_verdict(db, inv, before)

    before = _do(client, apply)
    assert _asks(client) == _held()
    _do(client, undo)
    assert _asks(client) == _held("older")
    assert _ask(client, "investigations/older")["supersededBy"] is None


def test_an_analyst_who_needs_more_info_leaves_one_item(client: TestClient) -> None:
    _pair(client)
    assert _override(client, "newer", "needs_more_info").status_code == 200
    assert _asks(client) == _held("newer")


@pytest.mark.parametrize(
    "fields",
    [
        {"verdict": "false_positive", "report": {"verdict": "false_positive"}},
        {
            "verdict": "needs_more_info",
            "report": {"resolution": {"provenance": "pipeline_fallback"}},
            "is_fallback": True,
        },
    ],
    ids=["verdict of the model", "pipeline error"],
)
def test_a_failed_investigation_with_no_person_replaces_nothing(
    client: TestClient, fields: dict[str, Any]
) -> None:
    """NEGATIVE CONTROL. A verdict of the model on a failed investigation settles nothing."""
    _seed(client, "older", hours=3)
    _seed(client, "newer", hours=1, status="error", **fields)
    assert _asks(client) == _held("older")
    assert _current(client) == {"older"}
    assert _ask(client, "investigations/older")["supersededBy"] is None


def _threats(client: TestClient) -> list[str]:
    async def work(db: Any) -> list[str]:
        now = datetime.now(UTC).replace(tzinfo=None)
        rows, total = await inv_svc.standing_true_positives(
            db, since=now - timedelta(days=1), until=now
        )
        assert total == len(rows)
        return [inv.id for inv in rows]

    return list(_do(client, work))


def test_a_true_positive_of_the_analyst_stays_a_confirmed_threat(client: TestClient) -> None:
    """The older true positive is replaced. The threat must not leave with it."""
    _pair(client, verdict="true_positive")
    now = datetime.now(UTC).replace(tzinfo=None)

    async def of_rule(db: Any) -> tuple[bool, list[str]]:
        # The older one ended before this time, so it counts only while it stands.
        since = now - timedelta(hours=2)
        held = await db.scalar(select(rd_store._true_positive_since_sql(_RULE, since)))
        facts = await earlier._window_verdicts(db, now - timedelta(days=1))
        return bool(held), [fact.newest_id for fact in facts]

    assert _threats(client) == ["older"]
    assert _do(client, of_rule) == (True, ["older"])
    assert _override(client, "newer", "true_positive").status_code == 200
    assert _threats(client) == ["newer"]
    assert _do(client, of_rule) == (True, ["newer"])
    # NEGATIVE CONTROL: the false positive of the analyst ends the threat.
    assert _override(client, "newer", "false_positive").status_code == 200
    assert _threats(client) == []
    assert _do(client, of_rule) == (False, [])


@pytest.mark.parametrize(
    ("verdict", "stands"), [("false_positive", set()), (None, {"older"})], ids=["person", "none"]
)
def test_the_rule_of_the_campaigns_reads_the_same_condition(
    client: TestClient, verdict: str | None, stands: set[str]
) -> None:
    _pair(client, verdict="true_positive")
    if verdict:
        assert _override(client, "newer", verdict).status_code == 200

    async def work(db: Any) -> set[str]:
        rows = await campaign_svc._standing_true_positives(
            db, datetime.now(UTC).replace(tzinfo=None)
        )
        return {inv.id for inv in rows}

    assert _do(client, work) == stands
