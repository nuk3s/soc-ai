"""The count and the window of t_soc_list against the route of each page.

A list read replays the GET route of the page. The count in the chat must
equal the count on the page, and the window in the chat must be the window
of the route (review 2026-12-15). The hunts and the leads routes answer a
bare list, the presses route answers no total, and the notifications and the
alerts routes read a missing window as the last 24 hours.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import BulkPress, Investigation
from soc_ai.webui.chat_actions import views
from soc_ai.webui.inproc import Caller
from sqlalchemy import update

from tests.chat_action_helpers import ORIGIN, run
from tests.test_chat_action_injection import client  # noqa: F401
from tests.test_lead_chat_api import _seed_lead


def _view(client: TestClient, record_type: str, **typed: Any) -> dict[str, Any]:  # noqa: F811
    res = client.post(
        "/api/v1/probe/view", json={"record_type": record_type, "typed": typed}, headers=ORIGIN
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def test_the_hunts_count_is_the_count_of_the_page(client: TestClient) -> None:  # noqa: F811
    async def work(maker: Any) -> None:
        async with maker() as db:
            for n in range(3):
                await hunt_svc.create(db, objective=f"hunt {n}", started_by="admin")
            await db.commit()

    run(client, work)
    page = client.get("/api/v1/hunts").json()
    got = _view(client, "hunts", limit=2)
    assert (got["total"], got["shown"], got["more"]) == (len(page), 2, True)


def test_the_leads_count_is_the_count_of_the_page(client: TestClient) -> None:  # noqa: F811
    _seed_lead(client)
    page = client.get("/api/v1/leads", params={"status": "all"}).json()
    count = client.get("/api/v1/leads/count", params={"status": "all"}).json()
    got = _view(client, "leads", status="all")
    assert got["total"] == len(page) == count["total"] == got["shown"] == 1


def test_the_presses_count_is_the_count_of_the_page(client: TestClient) -> None:  # noqa: F811
    async def work(maker: Any) -> None:
        now = datetime.now(UTC).replace(tzinfo=None)
        async with maker() as db:
            for n in range(30):
                db.add(
                    BulkPress(
                        verb="archive",
                        by="admin",
                        at=now - timedelta(minutes=n),
                        reason="",
                        note="",
                        options={},
                        state="done",
                        results=[],
                    )
                )
            await db.commit()

    run(client, work)
    page = client.get("/api/v1/bulk/presses").json()["rows"]
    got = _view(client, "presses")
    assert (len(page), got["total"], got["shown"], got["more"]) == (30, 30, 25, True)


def test_the_notifications_with_no_window_read_all_time(client: TestClient) -> None:  # noqa: F811
    async def work(maker: Any) -> None:
        when = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=3)
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="a-1", started_by="seed", rule_name="ET X")
            await db.execute(
                update(Investigation)
                .where(Investigation.id == inv.id)
                .values(
                    status="complete",
                    verdict="true_positive",
                    confidence=0.9,
                    created_at=when,
                    event_at=when,
                    finished_at=when,
                )
            )
            await db.commit()

    run(client, work)
    all_time = client.get(
        "/api/v1/notifications", params={"since": "1970-01-01T00:00:00Z", "limit": 200}
    ).json()
    got = _view(client, "notifications")
    assert got["total"] == len(all_time) >= 1
    assert got["window"] == "The filter reads items at any age."
    # The Notifications page offers no "all": the link holds the custom
    # window of all time, so the page counts the rows of the chat.
    assert got["console_href"].startswith("/notifications?range=custom&from=1970-01-01")


async def test_the_alert_groups_with_no_window_state_the_window_of_the_route() -> None:
    seen: list[dict[str, Any]] = []

    async def route(_app: Any, _caller: Any, _method: str, _path: str, query: Any = None) -> Any:
        seen.append(dict(query or {}))
        return 200, {"groups": [{"ruleName": "ET X"}] * 3, "truncated": True}

    ctx: Any = SimpleNamespace(
        app=SimpleNamespace(routes=[]), caller=Caller(username="a", role="analyst")
    )
    with patch.object(views, "call_route", route):
        got = await views.list_records(ctx, "alert_groups")
        windowed = await views.list_records(ctx, "alert_groups", since="2026-12-01T00:00:00Z")
    assert seen[0] == {"range": "24h"}
    assert got["window"] == "The window is the last 24 hours."
    assert got["console_href"] == "/alerts?range=24h"
    # The grid cut the groups: the list has more.
    assert (got["total"], got["more"]) == (3, True)
    assert seen[1]["range"] == "custom"
    assert windowed["window"].startswith("The window starts at")


def test_the_leads_and_hunts_links_open_their_own_tab_and_archived_view(
    client: TestClient,  # noqa: F811
) -> None:
    """The leads and the hunts share the Hunts page (integration, 2026-12-15).

    The page opens on the Leads tab with no ``tab``, and the leads keep their
    Archived view in ``leads_archived``. The links of the chat named neither.
    """
    _seed_lead(client)
    leads = urlsplit(_view(client, "leads", status="all", archived=True)["console_href"])
    hunts = urlsplit(_view(client, "hunts", archived=True)["console_href"])
    assert leads.path == hunts.path == "/hunts"
    lead_q, hunt_q = parse_qs(leads.query), parse_qs(hunts.query)
    assert (lead_q["tab"], lead_q["leads_archived"]) == (["leads"], ["only"])
    assert "archived" not in lead_q
    assert (hunt_q["tab"], hunt_q["archived"]) == (["hunts"], ["only"])
    # The Hunts page offers no "all": the window of all time is a custom one.
    assert hunt_q["range"] == ["custom"]
    assert hunt_q["from"][0].startswith("1970-01-01")
